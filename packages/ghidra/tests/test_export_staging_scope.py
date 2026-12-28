"""Export caller staging contracts; actual Ghidra/sandbox qualification separate.

Backend stand-in inspects the actual caller arguments and mutates only the real
private working copy. It does not claim mount-namespace/JVM execution coverage.
"""
import getpass
from pathlib import Path
import stat
import subprocess
from types import SimpleNamespace
import xml.etree.ElementTree as ET

import pytest

from core.testing.bound_settings import split_settings
from packages.ghidra import headless


@pytest.fixture
def original_project(tmp_path):
    directory = tmp_path / 'original'
    directory.mkdir()
    gpr = directory / 'owned.gpr'
    gpr.write_bytes(b'original project header')
    rep = directory / 'owned.rep'
    rep.mkdir()
    (rep / 'data').write_bytes(b'original database bytes')
    (rep / 'data').chmod(0o640)
    (rep / 'project.prp').write_text('<ROOT><STATE NAME="OWNER" VALUE="owned-original-other-user"/></ROOT>')
    return gpr


def original_facts(gpr):
    return {str(path.relative_to(gpr.parent)): (
        path.read_bytes(), stat.S_IMODE(path.stat().st_mode), path.stat().st_ino,
        path.stat().st_mtime_ns, path.stat().st_nlink)
        for path in (gpr, gpr.with_suffix('.rep') / 'data', gpr.with_suffix('.rep') / 'project.prp')}


def inspect_actual_export(cmd, kwargs, output, original, work_seen):
    settings, cmd = split_settings(cmd)
    assert settings.keys() == set(headless.JVM_SETTINGS) - {'GHIDRA_INSTALL_DIR'}
    assert settings.items() <= kwargs['env'].items()
    # Only the private work folder: the export's own folder may be home.
    assert kwargs['target'] == kwargs['output'] == cmd[1]
    assert 'writable_paths' not in kwargs
    assert kwargs['block_network'] is True and kwargs['restrict_reads'] is True
    assert kwargs['capture_output'] is True and kwargs['text'] is True
    assert kwargs['env_caller_filtered'] is True and kwargs['timeout'] == 123
    work = Path(cmd[1])
    assert work.parent == output.parent and work.name.startswith('raptor-ghidra-work-')
    assert work != original.parent and work.is_dir()
    assert kwargs['env']['HOME'] == str(work)
    assert kwargs['env']['TMPDIR'] == str(work / 'jvm-tmp')
    assert kwargs['env']['XDG_CONFIG_HOME'] == str(work / '.config')
    assert kwargs['env']['XDG_CACHE_HOME'] == str(work / '.cache')
    assert f'-Duser.home={work}' in kwargs['env']['JAVA_TOOL_OPTIONS']
    assert f'-Djava.io.tmpdir={work / "jvm-tmp"}' in kwargs['env']['JAVA_TOOL_OPTIONS']
    assert (work / 'owned.gpr').read_bytes() == original.read_bytes()
    assert (work / 'owned.rep/data').read_bytes() == b'original database bytes'
    assert ET.fromstring((work / 'owned.rep/project.prp').read_text()).find('STATE').get('VALUE') == getpass.getuser()
    assert (work / 'scripts/ExportRaptor.java').read_text() == headless.EXPORT_SCRIPT_JAVA
    assert cmd[:3] == ['/opt/owned-ghidra/support/analyzeHeadless', str(work), 'owned']
    assert '-noanalysis' in cmd
    assert cmd[cmd.index('-scriptPath') + 1] == str(work / 'scripts')
    assert cmd[cmd.index('-postScript') + 1:][:2] == [
        'ExportRaptor.java', str(work / 'raptor-export.json')]
    # Real file operations on the actual copied project and scoped JVM dirs.
    # Caller must keep these under the writable private scope, avoiding
    # the nested read-only-target mount that caused the observed failure.
    (work / '.config').mkdir()
    (work / '.config/jdk-prefs').write_bytes(b'owned JVM preferences')
    (work / '.cache').mkdir()
    (work / 'jvm-tmp/probe').write_bytes(b'owned JVM temporary bytes')
    (work / 'owned.rep/data').write_bytes(b'owned working-copy mutation')
    work_seen.append(work)


@pytest.mark.parametrize('decompile', [False, True])
def test_export_working_copy_and_JVM_home_share_one_private_writable_folder(
        tmp_path, monkeypatch, original_project, decompile):
    output = tmp_path / 'exports/result.json'
    before = original_facts(original_project)
    seen = []

    def backend(cmd, **kwargs):
        inspect_actual_export(cmd, kwargs, output, original_project, seen)
        assert (cmd[-1] == 'decomp') is decompile
        (seen[0] / 'raptor-export.json').write_bytes(b'{"owned":true}')
        return SimpleNamespace(returncode=0, stdout='owned export', stderr='')

    monkeypatch.setattr(headless, '_find_headless', lambda: '/opt/owned-ghidra/support/analyzeHeadless')
    monkeypatch.setattr('core.sandbox.run', backend)
    assert headless.export_project(original_project, output, decompile=decompile, timeout=123) == output
    assert output.read_bytes() == b'{"owned":true}'
    assert len(seen) == 1 and not seen[0].exists()
    assert list(output.parent.glob('raptor-ghidra-work-*')) == []
    assert original_facts(original_project) == before


@pytest.mark.parametrize('failure', ['nonzero', 'missing-output', 'timeout', 'os-error', 'abort'])
def test_export_staging_failure_preserves_original_and_retires_working_copy(
        tmp_path, monkeypatch, original_project, failure):
    output = tmp_path / 'exports/result.json'
    before = original_facts(original_project)
    seen = []
    stop = KeyboardInterrupt('owned export stopped')

    def backend(cmd, **kwargs):
        inspect_actual_export(cmd, kwargs, output, original_project, seen)
        if failure == 'timeout':
            raise subprocess.TimeoutExpired(cmd, kwargs['timeout'])
        if failure == 'os-error':
            raise OSError('owned launch failure')
        if failure == 'abort':
            raise stop
        return SimpleNamespace(returncode=1 if failure == 'nonzero' else 0,
            stdout='owned primary export diagnostic', stderr='owned secondary diagnostic')

    monkeypatch.setattr(headless, '_find_headless', lambda: '/opt/owned-ghidra/support/analyzeHeadless')
    monkeypatch.setattr('core.sandbox.run', backend)
    if failure == 'abort':
        with pytest.raises(KeyboardInterrupt) as caught:
            headless.export_project(original_project, output, timeout=123)
        assert caught.value is stop
    else:
        message = {'nonzero': 'exited 1', 'missing-output': 'output file not created',
            'timeout': 'timed out after 123s', 'os-error': 'failed to run analyzeHeadless: owned launch failure'}[failure]
        with pytest.raises(headless.GhidraError, match=message) as caught:
            headless.export_project(original_project, output, timeout=123)
        if failure == 'nonzero':
            assert 'owned primary export diagnostic' in str(caught.value)
            assert 'owned secondary diagnostic' in str(caught.value)
    assert len(seen) == 1 and not seen[0].exists()
    assert list(output.parent.glob('raptor-ghidra-work-*')) == []
    assert not output.exists()
    assert original_facts(original_project) == before


def _export(monkeypatch, project, output, leave):
    monkeypatch.setattr(headless, '_find_headless', lambda: '/opt/owned-ghidra/support/analyzeHeadless')
    launches = []

    def backend(cmd, **kwargs):
        launches.append(cmd)
        leave(Path(split_settings(cmd)[1][1]) / 'raptor-export.json')
        return SimpleNamespace(returncode=0, stdout='', stderr='')

    monkeypatch.setattr('core.sandbox.run', backend)
    try:
        return headless.export_project(project, output)
    finally:
        assert len(launches) == (0 if output.parent.name == 'raptor' else 1)


def test_export_never_passes_on_a_link_or_an_older_export(tmp_path, monkeypatch, original_project):
    private = tmp_path / 'private.json'
    private.write_text('private')
    output = tmp_path / 'exports/result.json'
    output.parent.mkdir()
    output.write_text('older')
    for leave in (lambda staged: staged.symlink_to(private), lambda staged: None):
        with pytest.raises(headless.GhidraError, match='output file not created'):
            _export(monkeypatch, original_project, output, leave)
        assert output.read_text() == 'older' and not output.is_symlink()
    assert _export(monkeypatch, original_project, output,
                   lambda staged: staged.write_text('new')) == output
    assert output.read_text() == 'new'


def test_export_is_not_written_over_the_models_config(tmp_path, monkeypatch, original_project):
    config = tmp_path / 'raptor/models.json'
    config.parent.mkdir()
    config.write_text('operator config')
    monkeypatch.setenv('RAPTOR_CONFIG', str(config))
    with pytest.raises(headless.GhidraError, match='Refusing Ghidra export'):
        _export(monkeypatch, original_project, config, lambda staged: staged.write_text('{}'))
    assert config.read_text() == 'operator config'
