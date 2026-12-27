"""Linux scope computation must skip only provably unused macOS test work."""

import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'macos_test_scope.py'


@pytest.fixture(scope='module')
def scope():
    previous_path = sys.path
    try:
        sys.path = [str(SCRIPT.parent), *previous_path]
        import macos_test_scope as module
    finally:
        sys.path = previous_path
    origin = getattr(module, '__file__', None)
    spec = getattr(module, '__spec__', None)
    if (not isinstance(origin, str) or spec is None
            or not isinstance(spec.origin, str)
            or Path(origin).resolve() != SCRIPT.resolve()
            or Path(spec.origin).resolve() != SCRIPT.resolve()):
        raise ImportError('macos_test_scope was loaded from a foreign source')
    return module


def _module(tmp_path, text):
    path = tmp_path / 'test_platform.py'
    path.write_text(text)
    return path


@pytest.mark.parametrize('condition,skipped', [
    ('sys.platform != "linux"', True),
    ('sys.platform == "linux"', False),
    ('sys.platform != "darwin"', False),
    ('not sys.platform.startswith("linux")', True),
    ('not sys.platform.startswith(("linux", "darwin"))', False),
    ('sys.platform != "linux" or host_probe()', True),
    ('sys.platform != "linux" and host_probe()', False),
    ('sys.platform == "linux" or host_probe()', False),
    ('host_probe()', False),
    ('host_probe() or sys.platform != "linux"', False),
    ('True', True),
    ('False', False),
], ids=['linux-only', 'mac-only', 'darwin-only', 'linux-prefix', 'posix-prefixes',
        'or-unknown', 'and-unknown', 'unknown-or', 'unknown-probe', 'probe-before-platform', 'always', 'never'])
def test_conditions_are_proved_without_executing_tests(scope, tmp_path, condition, skipped):
    path = _module(tmp_path, f'import sys, pytest\npytestmark = pytest.mark.skipif({condition}, reason="owned")\n')
    assert scope.skipped_on_macos(path) is skipped


@pytest.mark.parametrize('text', [
    'import sys as _sys, pytest as _pytest\npytestmark = _pytest.mark.skipif(_sys.platform != "linux", reason="owned")',
    'from sys import platform as host\nimport pytest\npytestmark = pytest.mark.skipif(host != "linux", reason="owned")',
    'import sys, pytest\nlinux = pytest.mark.skipif(sys.platform != "linux", reason="owned")\npytestmark = [linux]',
    'import sys, pytest\npytestmark = pytest.mark.skipif(sys.platform != "linux", reason="owned")\npytestmark = [pytestmark, other_mark]',
], ids=['module-aliases', 'platform-import', 'marker-alias', 'marker-list'])
def test_aliases_and_marker_lists(scope, tmp_path, text):
    assert scope.skipped_on_macos(_module(tmp_path, text))


@pytest.mark.parametrize('suffix', [
    'pytestmark = []',
    'if unknown:\n    pytestmark = []',
    'pytestmark.clear()',
    'adjust(pytestmark)',
    'def adjust(mark=pytestmark):\n    mark.clear()\nadjust()',
    'pytestmark[0] = other',
    'alias = pytestmark\nalias.clear()',
    'del pytestmark',
    'globals()["pytestmark"] = []',
    'sys.platform = "linux"',
    'sys = other',
    'pytest.mark = other',
    'setattr(pytest, "mark", other)',
    'import other as sys',
    'from other import sys',
    'from other import *',
    'def sys():\n    pass',
    'if unknown:\n    import other as sys',
], ids=['replace-marker', 'conditional-marker', 'clear-marker', 'unknown-consumer', 'default-argument', 'element-write', 'marker-alias', 'delete-marker', 'dynamic-globals', 'platform-write', 'module-rebinding', 'factory-write', 'dynamic-setattr', 'import-rebinding', 'from-rebinding', 'star-import', 'function-rebinding', 'conditional-import'])
def test_reassignment_or_unknown_mutation_keeps_real_runner(scope, tmp_path, suffix):
    path = _module(tmp_path, 'import sys, pytest\npytestmark = pytest.mark.skipif(sys.platform != "linux", reason="owned")\n' + suffix)
    assert not scope.skipped_on_macos(path)


@pytest.mark.parametrize('text', [
    'import pytest\n@pytest.mark.skipif(True, reason="owned")\ndef test_one(): pass',
    'pytestmark = custom_mark()',
    'pytestmark =',
], ids=['individual-mark', 'computed-marker', 'invalid-source'])
def test_unknown_or_per_test_marks_cannot_skip_a_whole_file(scope, tmp_path, text):
    assert not scope.skipped_on_macos(_module(tmp_path, text))


def test_selection_omits_linux_files_and_keeps_shared_mac_and_unknown(scope, tmp_path):
    linux = _module(tmp_path, 'import sys, pytest\npytestmark = pytest.mark.skipif(sys.platform != "linux", reason="owned")')
    shared = tmp_path / 'shared.py'
    shared.write_text('def test_shared(): pass')
    audit = tmp_path / scope.AUDIT_FILE
    audit.parent.mkdir(parents=True)
    audit.write_text('def test_native(): pass')
    assert scope.selection(tmp_path, [linux.name]) == {'run': False, 'files': [], 'native_audit': False}
    result = scope.selection(tmp_path, [linux.name, shared.name, str(scope.AUDIT_FILE), 'unknown.py'])
    assert result == {'run': True, 'files': sorted([shared.name, str(scope.AUDIT_FILE), 'unknown.py']), 'native_audit': True}
    assert scope.selection(tmp_path, [shared.name])['native_audit'] is False
    assert scope.selection(tmp_path, ['core/sandbox/tests'])['native_audit'] is True


def test_empty_selection_and_cli_outputs(scope, tmp_path, monkeypatch):
    assert scope.selection(tmp_path, []) == {'run': False, 'files': [], 'native_audit': False}
    path = _module(tmp_path, 'import sys, pytest\npytestmark = pytest.mark.skipif(sys.platform != "linux", reason="owned")')
    output = tmp_path / 'outputs'
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('SANDBOX_FILES', path.name)
    monkeypatch.setenv('SCOPE_MODE', 'scoped')
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    scope.main()
    assert output.read_text() == 'run=false\nfiles=\nnative_audit=false\n'


@pytest.mark.parametrize('selector', [
    'core/sandbox/tests/test_models_config_protection.py',
    'core/sandbox/tests/test_models_config_protection.py::test_native_seatbelt_denies_config_through_broad_read_grant',
])
def test_native_integration_file_and_node_activate_explicit_macos_phase(scope, tmp_path, selector):
    path = tmp_path / selector.partition('::')[0]
    path.parent.mkdir(parents=True)
    path.write_text('def test_owned(): pass')
    assert scope.selection(tmp_path, [selector]) == {
        'run': True, 'files': [selector], 'native_audit': True,
    }
    shared = tmp_path / 'test_shared.py'
    shared.write_text('def test_owned(): pass')
    assert scope.selection(tmp_path, [shared.name])['native_audit'] is False


def test_explicit_macos_phase_includes_linux_skipped_seatbelt_integration_cases():
    root = Path(__file__).resolve().parents[3]
    workflow = (root / '.github/workflows/tests.yml').read_text()
    step = workflow.split('      - name: Run native audit checks (macOS slow)\n', 1)[1]
    step = step.split('      - name:', 1)[0]
    assert '-m "(slow or integration) and darwin_native"' in step
    assert 'core/sandbox/tests/test_macos_spawn.py -v' in step
    assert ('core/sandbox/tests/test_models_config_protection.py::'
            'test_native_seatbelt_denies_config_through_broad_read_grant') in step


@pytest.mark.parametrize('mutation', ['linux.clear()', 'linux[0] = other', 'alias = linux\nalias.clear()'],
                         ids=['method-call', 'element-write', 'escaped-alias'])
def test_mutated_marker_aliases_keep_runner(scope, tmp_path, mutation):
    text = ('import sys, pytest\n'
            'linux = [pytest.mark.skipif(sys.platform != "linux", reason="owned")]\n'
            'pytestmark = linux\n' + mutation)
    assert not scope.skipped_on_macos(_module(tmp_path, text))


def test_relative_platform_import_is_not_treated_as_stdlib_sys(scope, tmp_path):
    path = _module(tmp_path, 'from .sys import platform as host\nimport pytest\npytestmark = pytest.mark.skipif(host != "linux", reason="owned")')
    assert not scope.skipped_on_macos(path)


def test_conditionally_rebound_marker_alias_keeps_runner(scope, tmp_path):
    path = _module(tmp_path, 'import sys, pytest\nlinux = pytest.mark.skipif(sys.platform != "linux", reason="owned")\nif unknown:\n    linux = other\npytestmark = linux')
    assert not scope.skipped_on_macos(path)


@pytest.mark.parametrize('mode', [None, '', 'full', 'unknown'], ids=['missing', 'empty', 'forced', 'unexpected'])
def test_forced_or_unknown_scope_keeps_full_macos_backstop(scope, tmp_path, monkeypatch, mode):
    path = _module(tmp_path, 'import sys, pytest\npytestmark = pytest.mark.skipif(sys.platform != "linux", reason="owned")')
    output = tmp_path / 'outputs'
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('SANDBOX_FILES', path.name)
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    if mode is None:
        monkeypatch.delenv('SCOPE_MODE', raising=False)
    else:
        monkeypatch.setenv('SCOPE_MODE', mode)
    scope.main()
    assert output.read_text() == f'run=true\nfiles={path.name}\nnative_audit=true\n'


@pytest.mark.parametrize('kind', ['module', 'platform-value', 'pytest-factory'])
def test_restored_import_cannot_rewrite_an_earlier_marker(scope, tmp_path, monkeypatch, kind):
    import sys
    from types import ModuleType, SimpleNamespace

    platform_module = ModuleType('_owned_marker_platform')
    platform_module.platform = 'linux'
    marker_module = ModuleType('_owned_marker_factory')
    marker_module.mark = SimpleNamespace(skipif=lambda *args, **kwargs: pytest.mark.skipif(False, reason='owned'))
    monkeypatch.setitem(sys.modules, platform_module.__name__, platform_module)
    monkeypatch.setitem(sys.modules, marker_module.__name__, marker_module)
    if kind == 'module':
        text = ('import _owned_marker_platform as sys\nimport pytest\n'
                'pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="owned")\n'
                'import sys\n')
    elif kind == 'platform-value':
        text = ('from _owned_marker_platform import platform as host\nimport pytest\n'
                'pytestmark = pytest.mark.skipif(host != "linux", reason="owned")\n'
                'from sys import platform as host\n')
    else:
        text = ('import _owned_marker_factory as pytest\n'
                'pytestmark = pytest.mark.skipif(True, reason="owned")\n'
                'import pytest\n')
    path = _module(tmp_path, text)
    # Execute only this owned fixture, with real pytest marker objects. Its
    # earlier skip condition remains False after the later import restores.
    namespace = {'__name__': '_owned_marker_fixture'}
    exec(compile(text, str(path), 'exec'), namespace)
    assert namespace['pytestmark'].mark.args == (False,)
    assert not scope.skipped_on_macos(path)
    assert scope.selection(tmp_path, [path.name]) == {
        'run': True, 'files': [path.name], 'native_audit': False}


@pytest.mark.parametrize('text', [
    'import sys, pytest\npytestmark = pytest.mark.skipif(sys.platform != "linux", reason="owned")\nimport sys\nimport pytest',
    'from sys import platform as host\nimport pytest\npytestmark = pytest.mark.skipif(host != "linux", reason="owned")\nfrom sys import platform as host',
    'import os as helper\nimport json as helper\nimport sys, pytest\npytestmark = pytest.mark.skipif(sys.platform != "linux", reason="owned")',
    'import sys, pytest\nｐｙｔｅｓｔｍａｒｋ = pytest.mark.skipif(sys.platform != "linux", reason="owned")',
], ids=['identical-module-imports', 'identical-value-imports', 'unrelated-alias-collision', 'normalized-marker-name'])
def test_unambiguous_skip_proofs_still_omit_runner(scope, tmp_path, text):
    path = _module(tmp_path, text)
    assert scope.skipped_on_macos(path)
    assert not scope.selection(tmp_path, [path.name])['run']


def test_no_module_marker_needs_no_whole_tree_walk(scope, tmp_path, monkeypatch):
    from types import SimpleNamespace

    path = _module(tmp_path, 'import pytest\nclass TestOne:\n    pytestmark = pytest.mark.skip\n    def test_a(self): pass\n')
    facade = SimpleNamespace(**vars(scope.ast))
    facade.walk = lambda *args: pytest.fail('walked a file without a module marker')
    monkeypatch.setattr(scope, 'ast', facade)
    assert not scope.skipped_on_macos(path)


@pytest.mark.parametrize('mutation', [
    'sys.platform = "linux"', 'setattr(sys, "platform", "linux")', 'sys = proxy',
], ids=['attribute-write', 'dynamic-write', 'name-write'])
def test_ambiguous_aliases_keep_existing_mutation_guards(scope, tmp_path, mutation):
    # Inspect only: executing this fixture would mutate the real sys module.
    text = ('import other as sys\nimport sys\n' + mutation + '\n'
            'from sys import platform as host\nimport pytest\n'
            'pytestmark = pytest.mark.skipif(host != "linux", reason="owned")\n')
    assert not scope.skipped_on_macos(_module(tmp_path, text))


@pytest.mark.parametrize('text', [
    'import pytest\npytestmark = pytest.mark.skipif(sys.platform != "linux", reason="owned")\nimport sys',
    'import pytest\npytestmark = pytest.mark.skipif(host != "linux", reason="owned")\nfrom sys import platform as host',
    'pytestmark = pytest.mark.skipif(True, reason="owned")\nimport pytest',
    'import pytest\nlinux = pytest.mark.skipif(sys.platform != "linux", reason="owned")\nimport sys\npytestmark = linux',
], ids=['module', 'platform-value', 'marker-factory', 'intermediate-marker'])
def test_imports_after_marker_keep_collection_failures_visible(scope, tmp_path, text):
    path = _module(tmp_path, text)
    # Execute only this owned module; no real platform state is changed.
    with pytest.raises(NameError):
        exec(compile(text, str(path), 'exec'), {'__name__': '_owned_late_import'})
    assert not scope.skipped_on_macos(path)
    assert scope.selection(tmp_path, [path.name]) == {
        'run': True, 'files': [path.name], 'native_audit': False}
