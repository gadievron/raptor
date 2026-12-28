"""Image publication follows actual Git inputs, including deletes and renames."""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import module_registry_scope


from core.testing.module_bindings import patch_module_attribute


SCRIPTS = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", sys.path.copy()), module_registry_scope('ci_change_scope', 'dockerhub_scope') as modules:
    modules.pop('ci_change_scope', None)
    modules.pop('dockerhub_scope', None)
    sys.path.insert(0, str(SCRIPTS))
    import ci_change_scope as changes
    import dockerhub_scope as image


import json
from copy import deepcopy

with patch.object(sys, "path", sys.path.copy()), module_registry_scope(
        'ci_change_scope', 'codeql_scope', 'runtime_universe',
        'sandbox_wrapper_scope', 'sandbox_wrapper_tests') as modules:
    for name in ('codeql_scope', 'runtime_universe', 'sandbox_wrapper_scope', 'sandbox_wrapper_tests'):
        modules.pop(name, None)
    modules['ci_change_scope'] = changes
    sys.path.insert(0, str(SCRIPTS))
    import sandbox_wrapper_scope as scope
    from sandbox_wrapper_tests import registry_errors


@pytest.fixture(scope="module", autouse=True)
def _registered_helpers():
    with module_registry_scope('ci_change_scope', 'dockerhub_scope', 'sandbox_wrapper_scope') as modules:
        modules['ci_change_scope'] = changes
        modules['dockerhub_scope'] = image
        modules['sandbox_wrapper_scope'] = scope
        yield


def git(repo, *args):
    return subprocess.check_output(['git', '-c', 'core.hooksPath=/dev/null', *args], cwd=repo, stderr=subprocess.DEVNULL).decode().strip()


def commit(repo):
    git(repo, 'add', '.')
    git(repo, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'test')
    return git(repo, 'rev-parse', 'HEAD')


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, 'init', '-q')
    for name in image.BUILD_INPUTS + [image.SCOPE_SCRIPT]:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if name != ".github/actions/enable-userns":
            path.write_text('input\n')
        else:
            path.mkdir()
            (path / 'action.yml').write_text('input\n')
    (tmp_path / '.devcontainer/helper.py').write_text('print(1)\n')
    (tmp_path / '.devcontainer/notices').mkdir()
    (tmp_path / '.devcontainer/notices/LICENSE').write_text('notice\n')
    (tmp_path / image.DOCKERFILE).write_text('FROM base\nCOPY .devcontainer/helper.py /helper\nCOPY .devcontainer/notices/ /notices/\nCOPY pyproject.toml uv.lock /tmp/\n')
    (tmp_path / 'pyproject.toml').write_text('[project]\n')
    (tmp_path / 'uv.lock').write_text('lock\n')
    commit(tmp_path)
    return tmp_path


@pytest.mark.parametrize('name,expected', [
    ('README.md', False), ('docs/installation.md', False),
    ('.github/published-image.json', False),
    ('.github/scripts/dockerhub_scope.py', False),
    ('.devcontainer/README.md', False), ('.devcontainer/test_helper.py', False),
    ('.github/scripts/report_sbom_licenses.py', False), ('core/oci/tests/test_ownership.py', False),
    ('.gitattributes', True), ('.devcontainer/.gitattributes', True),
    ('.dockerignore', True), ('.devcontainer/Dockerfile.dockerignore', True),
    ('.devcontainer/helper.py', True), ('.devcontainer/notices/LICENSE', True),
    ('.devcontainer/notices/NEW_NOTICE', True), ('pyproject.toml', True), ('uv.lock', True),
    ('.github/actions/enable-userns/action.yml', True),
    ('.github/scripts/prepare_sbom.py', True),
    ('.github/scripts/check_playwright_source.py', True),
    ('.github/scripts/check_node_release.py', True),
    ('.github/scripts/write_sbom_checksums.py', True),
    ('.github/scripts/check_uv_provenance.py', True),
    ('.github/scripts/with-ubuntu-apt.sh', True),
    ('packages/sca/sbom_inventory/uv_provenance.py', True),
])
def test_image_inputs_not_audit_or_test_changes(repo, name, expected):
    base = git(repo, 'rev-parse', 'HEAD')
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('changed\n')
    commit(repo)
    assert image.should_build(repo, 'push', image.fingerprint(repo, base)) is expected


@pytest.mark.parametrize('operation', ['delete', 'rename', 'chmod'])
def test_removed_renamed_and_mode_changed_copy_inputs_build(repo, operation):
    base = image.fingerprint(repo, 'HEAD')
    path = repo / '.devcontainer/helper.py'
    if operation == 'delete':
        path.unlink()
    elif operation == 'rename':
        path.rename(path.with_name('renamed.py'))
    else:
        path.chmod(0o755)
    commit(repo)
    assert image.should_build(repo, 'push', base)


def test_selector_copied_into_image_is_still_an_image_input(repo):
    selector = repo / image.SCOPE_SCRIPT
    selector.write_text('selector version one\n')
    dockerfile = repo / image.DOCKERFILE
    dockerfile.write_text(dockerfile.read_text() + f'COPY {image.SCOPE_SCRIPT} /selector\n')
    commit(repo)
    published = image.fingerprint(repo, 'HEAD')
    selector.write_text('selector version two\n')
    commit(repo)
    assert image.should_build(repo, 'push', published)


def test_selector_comparison_errors_refuse_publication(repo, monkeypatch):
    git(repo, 'branch', '-M', 'main')
    git(repo, 'remote', 'add', 'origin', str(repo))
    monkeypatch.chdir(repo)
    monkeypatch.setenv('IMAGE_INPUTS', image.fingerprint(repo, 'HEAD'))
    real_run = image.subprocess.run

    def unavailable(command, *args, **kwargs):
        if command[:3] == ['git', 'diff', '--quiet']:
            raise subprocess.CalledProcessError(128, command)
        return real_run(command, *args, **kwargs)

    patch_module_attribute(monkeypatch, image, 'subprocess', 'run', unavailable)
    with pytest.raises(SystemExit) as error:
        image.main(['--check-main'])
    assert error.value.code == 2


def test_missing_selector_source_refuses_publication(repo, monkeypatch):
    (repo / image.SCOPE_SCRIPT).unlink()
    commit(repo)
    git(repo, 'branch', '-M', 'main')
    git(repo, 'remote', 'add', 'origin', str(repo))
    monkeypatch.chdir(repo)
    monkeypatch.setenv('IMAGE_INPUTS', image.fingerprint(repo, 'HEAD'))
    with pytest.raises(SystemExit) as error:
        image.main(['--check-main'])
    assert error.value.code == 2


def test_full_push_range_and_rename_keep_both_paths(repo):
    base = git(repo, 'rev-parse', 'HEAD')
    (repo / 'first.txt').write_text('one')
    commit(repo)
    (repo / '.devcontainer/helper.py').rename(repo / '.devcontainer/renamed.py')
    commit(repo)
    paths = changes.changed_paths(repo, base)
    assert {'first.txt', '.devcontainer/helper.py', '.devcontainer/renamed.py'} <= set(paths)


def test_nul_diff_preserves_newlines_in_paths(repo):
    base = git(repo, 'rev-parse', 'HEAD')
    (repo / 'line\nbreak.txt').write_text('one')
    commit(repo)
    assert changes.changed_paths(repo, base) == ['line\nbreak.txt']


@pytest.mark.parametrize('base', ['', '0' * 40, 'not-a-sha', '--help'])
def test_unknown_history_builds(repo, base):
    assert changes.changed_paths(repo, base) is None
    assert image.should_build(repo, 'push', base)


def test_missing_history_and_fetch_failure_build(repo, monkeypatch):
    def failed(*args, **kwargs):
        raise subprocess.CalledProcessError(1, args[0])
    patch_module_attribute(monkeypatch, changes, 'subprocess', 'run', failed)
    assert changes.changed_paths(repo, 'f' * 40) is None
    assert image.should_build(repo, 'push', None)


def test_schedule_and_release_force_security_refresh(repo):
    base = image.fingerprint(repo, 'HEAD')
    assert not image.should_build(repo, 'push', base)
    assert image.should_build(repo, 'schedule', base)
    assert image.should_build(repo, 'workflow_dispatch', base)


@pytest.mark.parametrize('text,expected', [
    ('COPY --from=base /uv /uv\nCOPY --chown=0:0 a b /dest/', ['a', 'b']),
    ('COPY ["file with spaces", "/dest"]', ['file with spaces']),
    ('COPY\ta /dest', ['a']), ('COPY a \\\n b /dest', ['a', 'b']),
])
def test_copy_syntax(text, expected):
    assert image.copy_sources(text) == expected


@pytest.mark.parametrize('source', ['$VARIABLE', '../outside', '/absolute', 'https://example.invalid/source'])
def test_unresolved_sources_are_not_silently_omitted(source):
    with pytest.raises(ValueError):
        image.copy_sources(f'COPY {source} /dest')


def test_unresolved_dockerfile_forces_build(repo):
    (repo / image.DOCKERFILE).write_text('FROM base\nCOPY $VARIABLE /dest\n')
    base = commit(repo)
    assert image.should_build(repo, 'push', base)


def test_image_scope_cli_skips_identical_inputs(repo, monkeypatch):
    monkeypatch.chdir(repo)
    monkeypatch.setenv('EVENT', 'push')
    monkeypatch.setattr(image, 'published_fingerprint', lambda: image.fingerprint(repo, 'HEAD'))
    output = repo / 'output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    image.main([])
    assert output.read_text().startswith('build=false\nfingerprint=')


def test_failed_publish_is_retried_after_unrelated_push(repo):
    published = image.fingerprint(repo, 'HEAD')
    (repo / '.devcontainer/helper.py').write_text('updated image input')
    commit(repo)  # Imagine its publish failed.
    (repo / '.devcontainer/README.md').write_text('unrelated next commit')
    commit(repo)
    assert image.should_build(repo, 'push', published)
    assert not image.should_build(repo, 'push', image.fingerprint(repo, 'HEAD'))


@pytest.mark.parametrize('valid,labels', [(True, True), (True, False), (False, True)])
def test_registry_label_requires_verified_config_digest(monkeypatch, valid, labels):
    import hashlib
    import io
    import json
    config = json.dumps({'config': {'Labels': {image.LABEL: 'a' * 64} if labels else {}}}).encode()
    digest = 'sha256:' + (hashlib.sha256(config).hexdigest() if valid else '0' * 64)
    class Opener:
        def open(self, request, timeout):
            if request.full_url.startswith('https://auth.docker.io/'):
                return io.BytesIO(b'{"token":"public-read-only"}')
            assert request.get_header('Authorization') == 'Bearer public-read-only'
            if '/manifests/' in request.full_url:
                return io.BytesIO(json.dumps({'config': {'digest': digest}}).encode())
            return io.BytesIO(config)
    monkeypatch.setattr(image.urllib.request, 'build_opener', lambda *args: Opener())
    assert image.published_fingerprint() == ('a' * 64 if valid and labels else None)


def test_registry_failure_does_not_suppress_build(monkeypatch, repo):
    class Broken:
        def open(self, *args, **kwargs):
            raise image.HTTPException('truncated response')
    monkeypatch.setattr(image.urllib.request, 'build_opener', lambda *args: Broken())
    assert image.published_fingerprint() is None
    assert image.should_build(repo, 'push', image.published_fingerprint())


def test_registry_redirect_does_not_forward_auth_to_cdn():
    request = image.urllib.request.Request('https://registry-1.docker.io/blob', headers={'Authorization': 'Bearer read-only'})
    redirected = image.RegistryRedirects().redirect_request(request, None, 302, 'Moved', {}, 'https://cdn.example.invalid/blob')
    assert redirected.get_header('Authorization') is None
    with pytest.raises(ValueError):
        image.RegistryRedirects().redirect_request(request, None, 302, 'Moved', {}, 'http://cdn.example.invalid/blob')


def test_every_actual_image_input_can_wake_the_publish_workflow():
    """A future COPY outside .devcontainer must also extend the event filter."""
    import ast
    import re
    root = SCRIPTS.parents[1]
    workflow = (root / '.github/workflows/dockerhub-publish.yml').read_text()
    patterns = [ast.literal_eval(value) for value in re.findall(r"^      - ('[^']*')$", workflow, re.MULTILINE)]
    sources = image.BUILD_INPUTS + image.OPTIONAL_INPUTS + image.copy_sources((root / image.DOCKERFILE).read_text())
    sources += image.attribute_inputs(sources)
    def covered(source):
        source = source.rstrip('/')
        return any(source == p or p == '**/.gitattributes' and source.endswith('/.gitattributes') or p.endswith('/**') and
                   (source == p[:-3] or source.startswith(p[:-3] + '/')) for p in patterns)
    assert all(covered(source) for source in sources), [source for source in sources if not covered(source)]
    assert covered(image.SCOPE_SCRIPT)  # selector changes must still wake the scope job
    assert 'schedule:' in workflow  # mutable external image/package inputs need refreshing


@pytest.mark.parametrize('change,expected', [('README.md', True), ('.devcontainer/helper.py', False),
                                                     ('.github/scripts/dockerhub_scope.py', False)])
def test_main_movement_only_supersedes_changed_image_inputs(repo, change, expected):
    built_sha = git(repo, 'rev-parse', 'HEAD')
    built_inputs = image.fingerprint(repo, 'HEAD')
    git(repo, 'branch', '-M', 'work')
    (repo / change).write_text('new main content')
    newer = commit(repo)
    git(repo, 'update-ref', 'refs/heads/main', newer)
    git(repo, 'checkout', '-q', '--detach', built_sha)
    git(repo, 'remote', 'add', 'origin', str(repo))
    assert image.matches_main(repo, built_inputs) is expected
    assert not image.matches_main(repo, '')  # no fingerprint needs the exact commit


def test_publication_cannot_continue_when_main_cannot_be_verified(repo, monkeypatch):
    monkeypatch.chdir(repo)
    monkeypatch.setenv('IMAGE_INPUTS', image.fingerprint(repo, 'HEAD'))
    with pytest.raises(SystemExit) as error:
        image.main(['--check-main'])
    assert error.value.code == 2


@pytest.mark.parametrize('status,expected', [(1, 0), (2, 2)])
def test_workflow_does_not_publish_on_supersession_or_failed_main_lookup(tmp_path, status, expected):
    import os
    import textwrap
    root = SCRIPTS.parents[1]
    workflow = (root / '.github/workflows/dockerhub-publish.yml').read_text()
    step = workflow.split('      - name: Publish verified image\n', 1)[1]
    script = textwrap.dedent(step.split('        run: |\n', 1)[1])
    python = tmp_path / 'python3'
    python.write_text(f'#!/bin/sh\nexit {status}\n')
    python.chmod(0o755)
    skopeo = tmp_path / 'skopeo'
    skopeo.write_text('#!/bin/sh\ntouch "$PUBLISH_MARKER"\n')
    skopeo.chmod(0o755)
    marker = tmp_path / 'published'
    result = subprocess.run(['bash', '-c', script], env=dict(os.environ,
        PATH=str(tmp_path) + os.pathsep + os.defpath, INPUT_TAG='', IMAGE_INPUTS='a' * 64,
        TAGS='image:latest', PUBLISH_MARKER=str(marker)), capture_output=True, text=True)
    assert result.returncode == expected, result.stdout + result.stderr
    assert not marker.exists()


def _reference_fingerprint(repo, ref='HEAD'):
    """Original per-path Git protocol: published fingerprint compatibility."""
    import hashlib

    def tree(*args):
        return subprocess.check_output(['git', *args], cwd=repo, stderr=subprocess.DEVNULL)
    dockerfile = tree('show', f'{ref}:{image.DOCKERFILE}').decode()
    required = sorted(set(image.BUILD_INPUTS + image.copy_sources(dockerfile)))
    optional = sorted(set(image.OPTIONAL_INPUTS + image.attribute_inputs(required)))
    digest = hashlib.sha256()
    for source in required + optional:
        records = tree('ls-tree', '-r', '-z', ref, '--', source)
        if source in required and not records:
            raise ValueError('missing image input: ' + source)
        digest.update(source.encode() + b'\0' + records)
    return digest.hexdigest()


def _record_fingerprint_git(monkeypatch):
    from types import SimpleNamespace

    calls = []
    def execute(command, **kwargs):
        calls.append(command)
        return subprocess.check_output(command, **kwargs)
    monkeypatch.setattr(image, 'subprocess', SimpleNamespace(
        check_output=execute, DEVNULL=subprocess.DEVNULL, SubprocessError=subprocess.SubprocessError))
    return calls


@pytest.mark.parametrize('shape', [
    'ordinary', 'overlap', 'unusual-names', 'executable', 'symlink', 'gitlink', 'gitlink-trailing',
    'root-copy', 'noncanonical', 'backslash', 'colon',
])
def test_fingerprint_matches_original_git_protocol(repo, monkeypatch, shape):
    import json

    sources = []
    if shape == 'overlap':
        sources = ['.devcontainer/', '.devcontainer/notices/LICENSE']
        (repo / '.devcontainer/notices-extra').write_text('prefix collision\n')
    elif shape == 'unusual-names':
        sources = ['.devcontainer/space name', '.devcontainer/café',
                   '.devcontainer/tab\tname', '.devcontainer/line\nname']
        for source in sources:
            (repo / source).write_text('owned input\n')
    elif shape == 'executable':
        (repo / '.devcontainer/helper.py').chmod(0o755)
    elif shape == 'symlink':
        sources = ['.devcontainer/link']
        (repo / sources[0]).symlink_to('notices/LICENSE')
    elif shape in {'gitlink', 'gitlink-trailing'}:
        sources = ['.devcontainer/vendor' + ('/' if shape == 'gitlink-trailing' else '')]
    elif shape == 'root-copy':
        sources = ['.']
    elif shape == 'noncanonical':
        sources = ['./.devcontainer/helper.py']
    elif shape in {'backslash', 'colon'}:
        sources = ['.devcontainer/back\\slash' if shape == 'backslash' else '.devcontainer/license:notice']
        (repo / sources[0]).write_text('owned input\n')
    dockerfile = repo / image.DOCKERFILE
    if sources:
        dockerfile.write_text(dockerfile.read_text() + 'COPY ' + json.dumps([*sources, '/extra/']) + '\n')
    # Present and absent optional attributes must both match the old protocol.
    (repo / '.gitattributes').write_text('*.py text eol=lf\n')
    git(repo, 'add', '-A')
    if shape in {'gitlink', 'gitlink-trailing'}:
        target = git(repo, 'rev-parse', 'HEAD')
        git(repo, 'update-index', '--add', '--cacheinfo', f'160000,{target},.devcontainer/vendor')
    git(repo, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'input shape')
    expected = _reference_fingerprint(repo)
    calls = _record_fingerprint_git(monkeypatch)
    assert image.fingerprint(repo, 'HEAD') == expected
    if shape in {'ordinary', 'overlap', 'unusual-names', 'executable', 'symlink', 'gitlink', 'gitlink-trailing'}:
        assert len(calls) == 2
        assert sum(command[1] == 'ls-tree' for command in calls) == 1
    else:
        assert len(calls) > 2  # Ambiguous paths retain Git's own selection.


@pytest.mark.parametrize('source', ['.devcontainer/helper.py/', '.devcontainer/missing', '.devcontainer/*'])
def test_missing_or_unmodelled_input_still_refuses_fingerprint(repo, source):
    import json

    dockerfile = repo / image.DOCKERFILE
    dockerfile.write_text(dockerfile.read_text() + 'COPY ' + json.dumps([source, '/extra/']) + '\n')
    commit(repo)
    with pytest.raises(ValueError, match='missing image input'):
        image.fingerprint(repo, 'HEAD')
    assert image.should_build(repo, 'push', 'a' * 64)


def test_large_pathspec_list_keeps_bounded_git_commands(repo, monkeypatch):
    import json

    sources = [f'not-present-{i:04d}-' + 'x' * 40 for i in range(700)]
    dockerfile = repo / image.DOCKERFILE
    dockerfile.write_text(dockerfile.read_text() + 'COPY ' + json.dumps([*sources, '/extra/']) + '\n')
    commit(repo)
    calls = _record_fingerprint_git(monkeypatch)
    with pytest.raises(ValueError, match='missing image input'):
        image.fingerprint(repo, 'HEAD')
    assert all(len(command) == 7 for command in calls if command[1] == 'ls-tree')


def test_case_insensitive_pathspec_setting_retains_git_selection(repo, monkeypatch):
    # The Git tree can contain case-distinct paths even when the host cannot.
    blob = git(repo, 'hash-object', '-w', '.devcontainer/helper.py')
    git(repo, '-c', 'core.ignorecase=false', 'update-index', '--add', '--cacheinfo',
        f'100644,{blob},.DEVCONTAINER/helper.py')
    git(repo, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
        'commit', '-qm', 'case-distinct indexed input')
    monkeypatch.setenv('GIT_ICASE_PATHSPECS', '1')
    calls = _record_fingerprint_git(monkeypatch)
    # ls-tree currently rejects icase magic. If Git gains support, compare
    # its actual selections rather than freezing that version limitation.
    try:
        expected = _reference_fingerprint(repo)
    except subprocess.CalledProcessError as error:
        with pytest.raises(subprocess.CalledProcessError) as actual:
            image.fingerprint(repo, 'HEAD')
        assert actual.value.returncode == error.returncode
        assert image.should_build(repo, 'push', 'a' * 64)
    else:
        assert image.fingerprint(repo, 'HEAD') == expected
    assert all(len(command) == 7 for command in calls if command[1] == 'ls-tree')


@pytest.fixture
def tree(tmp_path, monkeypatch):
    monkeypatch.setenv('GITHUB_STEP_SUMMARY', str(tmp_path / 'summary'))
    def write(name, text):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    registry = {'wrappers': [], 'native': []}
    write('core/shared/helper.py', 'VALUE = 1\n')
    write('core/shared/common.py', 'VALUE = 1\n')
    write('core/unrelated/module.py', 'VALUE = 1\n')
    for name in ('one', 'two'):
        write(f'core/{name}/wrapper.py', 'from core.sandbox import run\nfrom core.shared import common\n'
              + ('from core.shared import helper\n' if name == 'one' else '')
              + 'def dispatch():\n    return run(["true"])\n')
        test = f'core/{name}/tests/test_wrapper.py'
        write(test, f'from core.{name} import wrapper\ndef test_contract():\n    pass\ndef test_native():\n    pass\n')
        registry['wrappers'].append({'source': f'core/{name}/wrapper.py', 'entrypoints': ['dispatch'],
                                      'contracts': [test + '::test_contract']})
        registry['native'].append({'id': name, 'platforms': {
            platform: {'tests': [test + '::test_native'], 'expected': 1}
            for platform in ('linux', 'darwin')}})
    assert registry_errors(tmp_path, registry) == []
    write('.github/sandbox-wrapper-tests.json', json.dumps(registry))
    return tmp_path, registry



@pytest.mark.parametrize('module', ['core.sandbox', 'core.ｓａｎｄｂｏｘ'], ids=['ordinary-import', 'normalized-import'])
def test_new_unregistered_caller_fails_before_any_skipping(tree, monkeypatch, module):
    root, _ = tree
    (root / 'core/unrelated/module.py').write_text(f'from {module} import run\ndef new():\n    run(["true"])\n')
    monkeypatch.chdir(root)
    monkeypatch.setenv('EVENT', 'push')
    monkeypatch.setattr(scope, 'changed_paths', lambda *args: pytest.fail('selection ran before registration'))
    with pytest.raises(SystemExit, match='unregistered sandbox wrapper'):
        scope.main()



def test_cli_always_runs_census_but_skips_unrelated_platform_work(tree, monkeypatch):
    root, _ = tree
    monkeypatch.chdir(root)
    monkeypatch.setenv('EVENT', 'push')
    monkeypatch.setattr(scope, 'changed_paths', lambda *args: ['.github/workflows/tests.yml'])
    output = root / 'output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    scope.main()
    assert 'run=false\n' in output.read_text()



def test_selection_summary_escapes_changed_paths(tree, monkeypatch):
    root, _ = tree
    monkeypatch.chdir(root)
    monkeypatch.setenv('EVENT', 'push')
    monkeypatch.setattr(scope, 'changed_paths', lambda *args: ['docs/<owned>&.md'])
    summary = root / 'summary'
    output = root / 'output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    monkeypatch.setenv('GITHUB_STEP_SUMMARY', str(summary))
    scope.main()
    assert 'run=false\n' in output.read_text()
    assert 'No platform runners' in summary.read_text()
    assert 'docs/&lt;owned&gt;&amp;.md' in summary.read_text()
    assert '<owned>' not in summary.read_text()



@pytest.mark.parametrize('case, expected, full', [
    ('docs-only', set(), False),
    ('one-wrapper', {'one'}, False),
    ('two-wrappers', {'one', 'two'}, False),
    ('missing-base', {'one', 'two'}, True),
    ('deleted-module', {'one', 'two'}, True),
    ('shared-harness', {'one', 'two'}, True),
], ids=['docs-only', 'one-wrapper', 'two-wrappers', 'missing-base', 'deleted-module', 'shared-harness'])
def test_merge_queue_scopes_complete_git_group(tree, monkeypatch, case, expected, full):
    from core.testing.gitrepo import git_run

    root, _ = tree
    git_run(root, 'init', '-b', 'main')
    git_run(root, 'add', '-A')
    git_run(root, 'commit', '-qm', 'group base')
    base = git_run(root, 'rev-parse', 'HEAD')
    docs = root / 'docs/guide.md'
    docs.parent.mkdir()
    docs.write_text('queued documentation change\n')
    git_run(root, 'add', '-A')
    git_run(root, 'commit', '-qm', 'first queued change')
    paths = []
    if case in {'one-wrapper', 'two-wrappers'}:
        paths.append('core/one/wrapper.py')
    if case == 'two-wrappers':
        paths.append('core/two/wrapper.py')
    if case == 'shared-harness':
        paths.append('pytest.ini')
    for rel in paths:
        path = root / rel
        path.write_text((path.read_text() if path.exists() else '') + '# queued change\n')
        git_run(root, 'add', '-A')
        git_run(root, 'commit', '-qm', 'additional queued change')
    if case == 'deleted-module':
        (root / 'core/shared/helper.py').unlink()
        git_run(root, 'add', '-A')
        git_run(root, 'commit', '-qm', 'queued removal')
    monkeypatch.chdir(root)
    monkeypatch.setenv('EVENT', 'merge_group')
    monkeypatch.setenv('BASE_SHA', '' if case == 'missing-base' else base)
    output = root / 'scope-output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    scope.main()
    rows = dict(line.split('=', 1) for line in output.read_text().splitlines())
    matrix = json.loads(rows['matrix'])['include']
    assert rows['run'] == str(bool(expected)).lower()
    assert {cell['platform'] for cell in matrix} == ({'linux', 'darwin'} if expected else set())
    for cell in matrix:
        assert set(cell['families']) == expected
        assert len(cell['contracts']) == len(expected)
        assert cell['full'] is full



@pytest.mark.parametrize('event', ['schedule', 'workflow_dispatch'])
def test_scheduled_and_manual_runs_ignore_diff_base(tree, monkeypatch, event):
    root, _ = tree
    monkeypatch.chdir(root)
    monkeypatch.setenv('EVENT', event)
    monkeypatch.setenv('BASE_SHA', 'a' * 40)
    monkeypatch.setattr(scope, 'changed_paths', lambda *args: pytest.fail('full run requested Git scoping'))
    output = root / 'scope-output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    scope.main()
    rows = dict(line.split('=', 1) for line in output.read_text().splitlines())
    matrix = json.loads(rows['matrix'])['include']
    assert len(matrix) == 2
    assert all(cell['full'] and set(cell['families']) == {'one', 'two'} for cell in matrix)



@pytest.fixture
def registry_git(tree):
    from core.testing.gitrepo import git_run

    root, registry = tree
    path = root / 'core/one/tests/test_wrapper.py'
    path.write_text(path.read_text() + '\ndef test_extra():\n    pass\n')
    git_run(root, 'init', '-b', 'main')
    git_run(root, 'add', '-A')
    git_run(root, 'commit', '-qm', 'registry comparison base')
    return root, registry, git_run(root, 'rev-parse', 'HEAD')



def _registry_step(root, registry, base, monkeypatch, *, payload=None):
    from core.testing.gitrepo import git_run

    (root / '.github/sandbox-wrapper-tests.json').write_text(
        json.dumps(registry, indent=2) if payload is None else payload)
    git_run(root, 'add', '-A')
    git_run(root, 'commit', '-qm', 'current registry selection')
    monkeypatch.chdir(root)
    monkeypatch.setenv('EVENT', 'merge_group')
    monkeypatch.setenv('BASE_SHA', base)
    output = root / 'scope-output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    scope.main()
    fields = dict(line.split('=', 1) for line in output.read_text().splitlines())
    matrix = json.loads(fields['matrix'])['include']
    assert fields['run'] == str(bool(matrix)).lower()
    return {cell['platform']: cell for cell in matrix}



@pytest.mark.parametrize('kind', ['count', 'selector'])
@pytest.mark.parametrize('platform', ['linux', 'darwin'])
def test_registry_cell_only_git_diff_keeps_other_platform_idle(registry_git, monkeypatch, kind, platform):
    root, registry, base = registry_git
    cell = registry['native'][0]['platforms'][platform]
    cell['expected'] = 2
    if kind == 'selector':
        cell['tests'].append('core/one/tests/test_wrapper.py::test_extra')
    matrix = _registry_step(root, registry, base, monkeypatch)
    assert set(matrix) == {platform}
    assert matrix[platform]['families'] == ['one']
    assert matrix[platform]['contracts'] == []
    assert matrix[platform]['full'] is False



def test_registry_formatting_only_needs_no_platform_runner(registry_git, monkeypatch):
    root, registry, base = registry_git
    assert _registry_step(root, registry, base, monkeypatch) == {}



def test_registry_delta_unions_normal_source_selection(registry_git, monkeypatch):
    root, registry, base = registry_git
    registry['native'][0]['platforms']['linux']['expected'] = 2
    path = root / 'core/two/wrapper.py'
    path.write_text(path.read_text() + '# source changed\n')
    matrix = _registry_step(root, registry, base, monkeypatch)
    assert matrix['linux']['families'] == ['one', 'two']
    assert matrix['darwin']['families'] == ['two']
    for cell in matrix.values():
        assert cell['contracts'] == ['core/two/tests/test_wrapper.py::test_contract']
        assert cell['full'] is False



@pytest.mark.parametrize('other', ['global', 'deleted', 'unparseable', 'shared-opaque'])
def test_registry_narrowing_cannot_override_full_fallbacks(registry_git, monkeypatch, other):
    from core.testing.gitrepo import git_run

    root, registry, base = registry_git
    registry['native'][0]['platforms']['linux']['expected'] = 2
    if other == 'global':
        (root / 'uv.lock').write_text('owned change\n')
    elif other == 'deleted':
        (root / 'core/shared/helper.py').unlink()
    elif other == 'unparseable':
        (root / 'core/shared/helper.py').write_text('def broken(')
    else:
        (root / 'conftest.py').write_text('import importlib\nimportlib.import_module(unknown)\n')
        git_run(root, 'add', 'conftest.py')
        git_run(root, 'commit', '-qm', 'shared opaque fixture base')
        base = git_run(root, 'rev-parse', 'HEAD')
        path = root / 'core/two/wrapper.py'
        path.write_text(path.read_text() + '# runtime input changed\n')
    matrix = _registry_step(root, registry, base, monkeypatch)
    assert set(matrix) == {'linux', 'darwin'}
    assert all(cell['full'] and cell['families'] == ['one', 'two']
               and len(cell['contracts']) == 2 for cell in matrix.values())



def test_registry_delta_uses_comparison_base_not_previous_commit(registry_git, monkeypatch):
    from core.testing.gitrepo import git_run

    root, registry, base = registry_git
    registry['native'][0]['platforms']['linux']['expected'] = 2
    (root / '.github/sandbox-wrapper-tests.json').write_text(json.dumps(registry))
    git_run(root, 'add', '-A')
    git_run(root, 'commit', '-qm', 'first queued registry edit')
    # The next commit only changes formatting. HEAD^ already has the new cell.
    matrix = _registry_step(root, registry, base, monkeypatch)
    assert set(matrix) == {'linux'} and matrix['linux']['families'] == ['one']
    assert matrix['linux']['full'] is False



def test_retired_old_selector_need_not_exist_in_current_tree(registry_git, monkeypatch):
    from core.testing.gitrepo import git_run

    root, registry, _ = registry_git
    old_cell = registry['native'][0]['platforms']['linux']
    old_cell['tests'].append('core/one/tests/test_wrapper.py::test_extra')
    old_cell['expected'] = 2
    (root / '.github/sandbox-wrapper-tests.json').write_text(json.dumps(registry))
    git_run(root, 'add', '-A')
    git_run(root, 'commit', '-qm', 'old selector exists at base')
    base = git_run(root, 'rev-parse', 'HEAD')
    old_cell['tests'].pop()
    old_cell['expected'] = 1
    path = root / 'core/one/tests/test_wrapper.py'
    path.write_text(path.read_text().replace('\ndef test_extra():\n    pass\n', ''))
    matrix = _registry_step(root, registry, base, monkeypatch)
    assert set(matrix) == {'linux', 'darwin'}  # Python change affects both.
    assert all(cell['families'] == ['one'] and not cell['full'] for cell in matrix.values())



@pytest.mark.parametrize('old', ['missing', 'json', 'schema', 'duplicate-id', 'unknown-cell',
                                 'zero-count', 'bad-tests', 'manual-type', 'null-native', 'unknown-wrapper'])
def test_unavailable_or_invalid_old_registry_keeps_full_selection(registry_git, monkeypatch, old):
    from core.testing.gitrepo import git_run

    root, registry, _ = registry_git
    path = root / '.github/sandbox-wrapper-tests.json'
    if old == 'missing':
        path.unlink()
    elif old == 'json':
        path.write_text('{')
    else:
        previous = deepcopy(registry)
        if old == 'schema':
            previous['version'] = 999
        elif old == 'duplicate-id':
            previous['native'].append(deepcopy(previous['native'][0]))
        elif old == 'unknown-cell':
            previous['native'][0]['platforms']['linux']['unknown'] = 'future policy'
        elif old == 'zero-count':
            previous['native'][0]['platforms']['linux']['expected'] = 0
        elif old == 'bad-tests':
            previous['native'][0]['platforms']['linux']['tests'] = 'not a selector list'
        elif old == 'manual-type':
            previous['native'][0]['platforms']['linux']['manual'] = 'false'
        elif old == 'null-native':
            previous['native'] = None
        else:
            previous['wrappers'][0]['unknown'] = 'future policy'
        path.write_text(json.dumps(previous))
    git_run(root, 'add', '-A')
    git_run(root, 'commit', '-qm', 'unavailable historical schema')
    base = git_run(root, 'rev-parse', 'HEAD')
    registry['native'][0]['platforms']['linux']['expected'] = 2
    matrix = _registry_step(root, registry, base, monkeypatch)
    assert all(cell['full'] and cell['families'] == ['one', 'two'] for cell in matrix.values())



@pytest.mark.parametrize('policy', ['wrapper', 'env', 'reason', 'manual', 'family-id', 'unknown'])
def test_registry_policy_changes_still_run_full_without_manual_opt_in(registry_git, monkeypatch, policy):
    root, registry, base = registry_git
    if policy == 'wrapper':
        registry['wrappers'][0]['discovery'] = 'owned additional policy review'
    elif policy == 'env':
        registry['native'][0]['env'] = {'OWNED_MODE': 'changed'}
    elif policy == 'reason':
        registry['native'][0]['platforms']['linux']['reason'] = 'new policy rationale'
    elif policy == 'manual':
        registry['native'][0]['platforms']['linux']['manual'] = True
    elif policy == 'family-id':
        registry['native'][0]['id'] = 'renamed'
    else:
        registry['future_policy'] = True
    matrix = _registry_step(root, registry, base, monkeypatch)
    assert set(matrix) == {'linux', 'darwin'} and all(cell['full'] for cell in matrix.values())
    expected_linux = ['two'] if policy == 'manual' else ['renamed', 'two'] if policy == 'family-id' else ['one', 'two']
    assert matrix['linux']['families'] == expected_linux
    assert len(matrix['linux']['contracts']) == 2



@pytest.mark.parametrize('base', ['', '0' * 40, 'HEAD', 'a' * 39, 'a' * 41, 'a' * 40 + ':other'])
def test_unverified_registry_base_never_runs_git(tmp_path, monkeypatch, base):
    from types import SimpleNamespace

    monkeypatch.setattr(scope, 'subprocess', SimpleNamespace(
        run=lambda *a, **k: pytest.fail('unverified revision reached Git')))
    assert scope.base_registry(tmp_path, base) is None



@pytest.mark.parametrize('failure', ['spawn', 'timeout', 'status'])
def test_registry_history_read_failures_are_unavailable(tmp_path, monkeypatch, failure):
    import subprocess
    from types import SimpleNamespace

    error = {'spawn': OSError('owned spawn failure'),
             'timeout': subprocess.TimeoutExpired(['git'], 10),
             'status': subprocess.CalledProcessError(128, ['git'])}[failure]
    def fail(*args, **kwargs):
        raise error
    private = SimpleNamespace(**vars(subprocess))
    private.run = fail
    monkeypatch.setattr(scope, 'subprocess', private)
    assert scope.base_registry(tmp_path, 'a' * 40) is None



@pytest.mark.parametrize('payload', [b'[]', b'null', b'{', b'\xff', b' ' * (2 * 1024 * 1024 + 1)],
                         ids=['list', 'null', 'json', 'encoding', 'oversized'])
def test_unreadable_registry_payload_is_unavailable(tmp_path, monkeypatch, payload):
    import subprocess
    from types import SimpleNamespace

    def read(command, **options):
        assert options['cwd'] == tmp_path and options['check'] is True
        assert options['stdout'] is subprocess.PIPE and options['stderr'] is subprocess.DEVNULL
        assert 0 < options['timeout'] <= 10
        if len(command) == 3:
            assert command == ['git', 'cat-file', '--batch-check=%(objectname) %(objecttype) %(objectsize)']
            assert options['input'] == b'a' * 40 + b':.github/sandbox-wrapper-tests.json\n'
            return SimpleNamespace(stdout=b'b' * 40 + b' blob ' + str(len(payload)).encode('ascii') + b'\n')
        assert command == ['git', 'cat-file', 'blob', 'b' * 40]
        assert len(payload) <= 2 * 1024 * 1024, 'oversized blob reached content read'
        assert 'input' not in options
        return SimpleNamespace(stdout=payload)
    private = SimpleNamespace(**vars(subprocess))
    private.run = read
    monkeypatch.setattr(scope, 'subprocess', private)
    assert scope.base_registry(tmp_path, 'a' * 40) is None



def test_registry_retirement_with_deleted_external_test_keeps_full(registry_git, monkeypatch):
    from core.testing.gitrepo import git_run

    root, registry, _ = registry_git
    retired = root / '.github/acceptance/old.py'
    retired.parent.mkdir(parents=True)
    retired.write_text('def test_old():\n    pass\n')
    cell = registry['native'][0]['platforms']['linux']
    cell['tests'] = ['.github/acceptance/old.py::test_old']
    (root / '.github/sandbox-wrapper-tests.json').write_text(json.dumps(registry))
    git_run(root, 'add', '-A')
    git_run(root, 'commit', '-qm', 'old external native selector')
    base = git_run(root, 'rev-parse', 'HEAD')
    retired.unlink()
    cell['tests'] = ['core/one/tests/test_wrapper.py::test_native']
    matrix = _registry_step(root, registry, base, monkeypatch)
    assert set(matrix) == {'linux', 'darwin'}
    assert all(cell['full'] and cell['families'] == ['one', 'two'] for cell in matrix.values())



@pytest.mark.parametrize('selector', [
    'not-a-selector', 'core/one/tests/test_wrapper.py',
    '/absolute.py::test_native', '../outside.py::test_native',
    'core/../outside.py::test_native', 'core//test.py::test_native',
    r'C:\outside.py::test_native', 'core/file.txt::test_native',
    'core/file.py::', 'core/file.py::not-a-name', 'core/file.py::class',
    'core/file.py::test_native[unfinished', 'core/file.py::test_native\n',
    'core/file.py::helper', 'core/file.py::TestContainer', 'core/file.py::testnative',
], ids=['no-file', 'no-node', 'absolute', 'parent', 'nested-parent', 'empty-part',
        'windows', 'not-python', 'empty-node', 'bad-name', 'keyword', 'parameter', 'newline',
        'helper', 'class-only', 'missing-test-prefix'])
def test_malformed_historical_selector_requires_full(registry_git, monkeypatch, selector):
    from core.testing.gitrepo import git_run

    root, registry, _ = registry_git
    previous = deepcopy(registry)
    previous['native'][0]['platforms']['linux']['tests'] = [selector]
    (root / '.github/sandbox-wrapper-tests.json').write_text(json.dumps(previous))
    git_run(root, 'add', '-A')
    git_run(root, 'commit', '-qm', 'historical selector shape')
    base = git_run(root, 'rev-parse', 'HEAD')
    registry['native'][0]['platforms']['linux']['expected'] = 2
    matrix = _registry_step(root, registry, base, monkeypatch)
    assert set(matrix) == {'linux', 'darwin'}
    assert all(cell['full'] and cell['families'] == ['one', 'two'] for cell in matrix.values())



@pytest.mark.parametrize('key', ['expected', 'tests', 'platforms', 'native'])
@pytest.mark.parametrize('where', ['old', 'current'])
def test_duplicate_registry_keys_require_full(registry_git, monkeypatch, where, key):
    from core.testing.gitrepo import git_run

    root, registry, base = registry_git
    current = deepcopy(registry)
    current['native'][0]['platforms']['linux']['expected'] = 2
    value = registry if where == 'old' else current
    raw = json.dumps(value)
    duplicate = {'expected': '999', 'tests': '[]', 'platforms': '{}', 'native': '[]'}[key]
    raw = raw.replace('"' + key + '":', '"' + key + '": ' + duplicate + ', "' + key + '":', 1)
    if where == 'old':
        (root / '.github/sandbox-wrapper-tests.json').write_text(raw)
        git_run(root, 'add', '-A')
        git_run(root, 'commit', '-qm', 'ambiguous historical registry')
        base = git_run(root, 'rev-parse', 'HEAD')
    matrix = _registry_step(root, current, base, monkeypatch, payload=raw if where == 'current' else None)
    assert set(matrix) == {'linux', 'darwin'}
    assert all(cell['full'] and cell['families'] == ['one', 'two'] for cell in matrix.values())



@pytest.mark.parametrize('encoding', ['utf-16', 'utf-8-sig'])
def test_historical_registry_uses_current_utf8_text_contract(registry_git, monkeypatch, encoding):
    from core.testing.gitrepo import git_run

    root, registry, _ = registry_git
    (root / '.github/sandbox-wrapper-tests.json').write_bytes(json.dumps(registry).encode(encoding))
    git_run(root, 'add', '-A')
    git_run(root, 'commit', '-qm', 'historical encoding differs from census')
    base = git_run(root, 'rev-parse', 'HEAD')
    registry['native'][0]['platforms']['linux']['expected'] = 2
    matrix = _registry_step(root, registry, base, monkeypatch)
    assert set(matrix) == {'linux', 'darwin'}
    assert all(cell['full'] for cell in matrix.values())



def test_oversized_registry_blob_is_rejected_before_content_capture(tmp_path, monkeypatch):
    import subprocess
    from types import SimpleNamespace

    metadata = ['git', 'cat-file', '--batch-check=%(objectname) %(objecttype) %(objectsize)']
    calls = []
    def read(command, **options):
        calls.append(command)
        if command[1] == 'show':  # Original reader captures the blob first.
            return SimpleNamespace(stdout=b' ' * (2 * 1024 * 1024 + 1))
        assert command == metadata
        return SimpleNamespace(stdout=b'b' * 40 + b' blob 2097153\n')
    private = SimpleNamespace(**vars(subprocess))
    private.run = read
    monkeypatch.setattr(scope, 'subprocess', private)
    assert scope.base_registry(tmp_path, 'a' * 40) is None
    assert calls == [metadata], 'oversized blob contents were requested before size admission'



@pytest.mark.parametrize('header', [
    b'not metadata\n', b'b' * 40 + b' tree 2\n', b'b' * 40 + b' blob -1\n',
    b'b' * 39 + b' blob 2\n', b'b' * 40 + b' blob 2\nextra\n',
])
def test_unverified_blob_metadata_never_reads_contents(tmp_path, monkeypatch, header):
    import subprocess
    from types import SimpleNamespace

    calls = []
    def read(command, **options):
        calls.append(command)
        assert len(command) == 3, 'unverified blob reached content capture'
        assert options['stderr'] is subprocess.DEVNULL
        return SimpleNamespace(stdout=header)
    private = SimpleNamespace(**vars(subprocess))
    private.run = read
    monkeypatch.setattr(scope, 'subprocess', private)
    assert scope.base_registry(tmp_path, 'a' * 40) is None
    assert len(calls) == 1



def test_metadata_and_blob_reads_share_one_deadline(tmp_path, monkeypatch):
    import subprocess
    from types import SimpleNamespace

    clock = iter([100.0, 111.0])
    monkeypatch.setattr(scope, 'time', SimpleNamespace(monotonic=lambda: next(clock)))
    calls = []
    def read(command, **options):
        calls.append(command)
        assert len(command) == 3, 'blob read began after the shared deadline'
        return SimpleNamespace(stdout=b'b' * 40 + b' blob 2\n')
    private = SimpleNamespace(**vars(subprocess))
    private.run = read
    monkeypatch.setattr(scope, 'subprocess', private)
    assert scope.base_registry(tmp_path, 'a' * 40) is None
    assert len(calls) == 1



@pytest.mark.parametrize('declared,body,expected', [
    (2, b'{}', {}), (1, b'{}', None),
    (2 * 1024 * 1024, b'{}' + b' ' * (2 * 1024 * 1024 - 2), {}),
], ids=['owned-blob', 'size-mismatch', 'at-size-cap'])
def test_registry_blob_read_uses_admitted_object_id(tmp_path, monkeypatch, declared, body, expected):
    import subprocess
    from types import SimpleNamespace

    calls = []
    def read(command, **options):
        calls.append(command)
        assert options['stdout'] is subprocess.PIPE and options['stderr'] is subprocess.DEVNULL
        assert 0 < options['timeout'] <= 10
        if len(command) == 3:
            return SimpleNamespace(stdout=b'b' * 40 + b' blob ' + str(declared).encode('ascii') + b'\n')
        assert command == ['git', 'cat-file', 'blob', 'b' * 40]
        return SimpleNamespace(stdout=body)
    private = SimpleNamespace(**vars(subprocess))
    private.run = read
    monkeypatch.setattr(scope, 'subprocess', private)
    assert scope.base_registry(tmp_path, 'a' * 40) == expected
    assert len(calls) == 2



@pytest.mark.parametrize('field,value', [
    ('expected', True), ('expected', 1.0), ('version', True), ('version', 1.0), ('manual', 0),
    ('key-order', None),
], ids=['expected-boolean', 'expected-float', 'version-boolean', 'version-float', 'manual-integer', 'key-order'])
def test_current_snapshot_types_must_match_census(registry_git, monkeypatch, field, value):
    from core.testing.gitrepo import git_run

    root, registry, _ = registry_git
    registry['version'] = 1
    registry['native'][0]['platforms']['linux']['manual'] = False
    previous = deepcopy(registry)
    previous['native'][0]['platforms']['linux']['tests'].append('core/one/tests/test_wrapper.py::test_extra')
    previous['native'][0]['platforms']['linux']['expected'] = 2
    (root / '.github/sandbox-wrapper-tests.json').write_text(json.dumps(previous))
    git_run(root, 'add', '-A')
    git_run(root, 'commit', '-qm', 'prior native cell with two selectors')
    base = git_run(root, 'rev-parse', 'HEAD')
    real_read = scope.current_registry
    reads = []
    def changed_snapshot(repo):
        # Deterministically change the owned file after the census read, not
        # the parsed census dictionary or a shared JSON/OS module binding.
        raw = deepcopy(registry)
        if field == 'key-order':
            raw = json.loads(json.dumps(raw, sort_keys=True))
        elif field == 'version':
            raw[field] = value
        else:
            raw['native'][0]['platforms']['linux'][field] = value
        (repo / '.github/sandbox-wrapper-tests.json').write_text(json.dumps(raw))
        reads.append(True)
        return real_read(repo)
    monkeypatch.setattr(scope, 'current_registry', changed_snapshot)
    matrix = _registry_step(root, registry, base, monkeypatch)
    assert reads == [True]
    if field == 'key-order':
        assert set(matrix) == {'linux'}
        assert matrix['linux']['families'] == ['one'] and not matrix['linux']['full']
    else:
        assert set(matrix) == {'linux', 'darwin'}
        assert all(cell['full'] and cell['families'] == ['one', 'two'] for cell in matrix.values())



@pytest.fixture
def summary_main(tree, monkeypatch):
    root, registry = tree
    assert Path(scope.__file__).resolve() == Path(__file__).resolve().parents[1] / 'sandbox_wrapper_scope.py'
    monkeypatch.chdir(root)
    monkeypatch.setenv('EVENT', 'push')
    changes = ['core/one/wrapper.py']
    monkeypatch.setattr(scope, 'changed_paths', lambda *args: changes)
    output, summary = root / 'outputs', root / 'summary'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    monkeypatch.setenv('GITHUB_STEP_SUMMARY', str(summary))
    return output, summary, scope.select(root, registry, changes)



def _summary_sink(monkeypatch, summary, stage, error, close_error=None):
    events = []
    real_open = open

    class Sink:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.close()

        def write(self, text):
            events.append('write')
            if stage == 'write':
                raise error
            return len(text)

        def close(self):
            events.append('close')
            if close_error is not None:
                raise close_error
            if stage == 'close':
                raise error

    def opened(path, *args, **kwargs):
        if Path(path) != summary:
            return real_open(path, *args, **kwargs)
        events.append('open')
        if stage == 'open':
            raise error
        return Sink()

    monkeypatch.setattr(scope, 'open', opened, raising=False)
    return events



def _assert_published_selection(output, expected):
    values = dict(line.split('=', 1) for line in output.read_text().splitlines())
    assert values['run'] == str(bool(expected['include'])).lower()
    assert json.loads(values['matrix']) == expected



@pytest.mark.parametrize('stage', ['open', 'write', 'close'])
def test_optional_summary_io_cannot_fail_published_selection(summary_main, monkeypatch, stage):
    output, summary, expected = summary_main
    events = _summary_sink(monkeypatch, summary, stage, OSError('owned summary refusal'))
    assert scope.main() is None
    _assert_published_selection(output, expected)
    assert events.count('close') == (0 if stage == 'open' else 1)



@pytest.mark.parametrize('stage', ['open', 'write', 'close'])
@pytest.mark.parametrize('kind', ['interrupt', 'exit'])
def test_optional_summary_preserves_protected_stops(summary_main, monkeypatch, stage, kind):
    output, summary, expected = summary_main
    error = KeyboardInterrupt('owned stop') if kind == 'interrupt' else SystemExit(17)
    _summary_sink(monkeypatch, summary, stage, error)
    with pytest.raises(type(error)) as caught:
        scope.main()
    assert caught.value is error
    _assert_published_selection(output, expected)



@pytest.mark.parametrize('kind', ['interrupt', 'exit'])
def test_summary_close_io_cannot_replace_protected_write_stop(summary_main, monkeypatch, kind):
    output, summary, expected = summary_main
    error = KeyboardInterrupt('owned write stop') if kind == 'interrupt' else SystemExit(17)
    events = _summary_sink(monkeypatch, summary, 'write', error,
                           close_error=OSError('owned close refusal'))
    with pytest.raises(type(error)) as caught:
        scope.main()
    assert caught.value is error and events.count('close') == 1
    _assert_published_selection(output, expected)



def test_required_selection_output_failure_remains_fatal(summary_main, monkeypatch):
    output, summary, _ = summary_main
    error = OSError('owned required output refusal')
    events = []
    real_open = open

    def opened(path, *args, **kwargs):
        events.append(Path(path))
        if Path(path) == output:
            raise error
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(scope, 'open', opened, raising=False)
    with pytest.raises(OSError) as caught:
        scope.main()
    assert caught.value is error and summary not in events
    assert not output.exists()



def test_absent_optional_summary_keeps_selection(summary_main, monkeypatch):
    output, summary, expected = summary_main
    monkeypatch.delenv('GITHUB_STEP_SUMMARY')
    events = _summary_sink(monkeypatch, summary, 'open', AssertionError('absent sink opened'))
    assert scope.main() is None
    _assert_published_selection(output, expected)
    assert events == []

