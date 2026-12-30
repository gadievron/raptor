"""CodeQL compatibility and database metadata use the same version facts."""

import os
import subprocess
import sys
import time
from unittest.mock import Mock

import pytest

from core import sandbox
from packages.codeql import version_probe
from packages.codeql.database_manager import DatabaseManager
from packages.codeql.query_runner import QueryRunner


@pytest.mark.parametrize('stdout,stderr,expected', [
    pytest.param('CodeQL command-line toolchain release 2.20.1.\n', '', '2.20.1', id='stdout'),
    pytest.param('', 'CodeQL command-line toolchain release 2.20.1.\n', '2.20.1', id='stderr'),
    pytest.param('Java 21.0.2\n', 'CodeQL command-line toolchain release 2.14.6.\n',
                 '2.14.6', id='dependency-version'),
    pytest.param('21.0.2\n', 'CodeQL command-line toolchain release 2.14.6.\n',
                 '2.14.6', id='named-banner-preferred'),
    pytest.param('2.20.1\n', '', '2.20.1', id='bare-wrapper'),
    pytest.param('Java 21.0.2\n', '', None, id='dependency-only'),
    pytest.param('CodeQL command-line toolchain release 2.20.1.\n',
                 'CodeQL command-line toolchain release 2.14.6.\n', None, id='conflicting-banners'),
    pytest.param('CodeQL command-line toolchain release 2.20.1-rc1.\n', '', None, id='prerelease'),
    pytest.param('garbage' * 10000, '2.20.1', None, id='oversized-output'),
])
def test_version_parser_accepts_only_unambiguous_codeql_facts(stdout, stderr, expected):
    assert version_probe.parse_version_output(stdout, stderr) == expected


@pytest.fixture
def binary(tmp_path):
    path = tmp_path / 'codeql'
    path.write_text('#!/bin/sh\nexit 0\n')
    path.chmod(0o755)
    return path


def test_query_cache_retries_failure_and_invalidates_launcher_replacement(binary, monkeypatch):
    from core.config import RaptorConfig
    monkeypatch.setattr(RaptorConfig, 'CODEQL_THREAT_MODELS_ENABLED', True)
    monkeypatch.setattr(RaptorConfig, 'CODEQL_THREAT_MODELS', ('local',))
    runner = QueryRunner(codeql_cli=str(binary))
    read = Mock(side_effect=[None, '2.20.1', '2.14.6'])
    monkeypatch.setattr(version_probe, 'read_codeql_version', read)
    assert runner.active_threat_models() == ()
    assert runner.active_threat_models() == ('local',)
    assert runner._codeql_version() == '2.20.1'
    assert runner.active_threat_models() == ('local',)
    before = binary.stat()
    replacement = binary.with_name('replacement')
    replacement.write_bytes(binary.read_bytes())
    os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
    replacement.replace(binary)
    assert runner.active_threat_models() == ()
    assert runner._codeql_version() == '2.14.6'
    assert read.call_count == 3


def test_all_codeql_consumers_use_the_shared_reader(binary, monkeypatch):
    import packages.codeql as codeql
    runner = QueryRunner(codeql_cli=str(binary))
    manager = DatabaseManager.__new__(DatabaseManager)
    manager.codeql_cli = str(binary)
    read = Mock(return_value='2.20.1')
    monkeypatch.setattr(version_probe, 'read_codeql_version', read)
    monkeypatch.setattr(codeql, '_resolve_cli', lambda: str(binary))
    assert runner._codeql_version() == manager.get_codeql_version() == codeql.version() == '2.20.1'
    assert len(read.call_args_list) == 3
    assert all(call.args == (str(binary),) for call in read.call_args_list)


def test_shared_probe_keeps_resolved_path_sandbox_and_temporary_wrapper(binary, monkeypatch):
    wrapped = []
    calls = []
    wrapper_path = binary.with_name('trusted-wrapper')
    wrapper_path.write_text('#!/bin/sh\nexit 0\n')
    wrapper_path.chmod(0o755)
    def wrapper(command, *, scoped):
        assert scoped  # The sandbox chooses the temporary folder.
        wrapped.append(command)
        return [str(wrapper_path), *command]
    def run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0,
            stdout='CodeQL command-line toolchain release 2.20.1.\n', stderr='')
    monkeypatch.setattr(version_probe, 'temporary_command', wrapper)
    monkeypatch.setattr(sandbox, 'run', run)
    assert version_probe.read_codeql_version(str(binary)) == '2.20.1'
    assert wrapped == [[str(binary), 'version']]
    command, options = calls[0]
    assert command == [str(wrapper_path), str(binary), 'version']
    assert options['block_network'] and options['restrict_reads'] and options['timeout'] == 30
    assert options['cwd'] == options['output'] and str(binary.parent) in options['tool_paths']


@pytest.mark.fresh_process
@pytest.mark.skipif(sys.platform != 'linux', reason='sandbox of Linux')
def test_the_version_is_read_in_the_sandbox(tmp_path):
    """Neither the program nor what it leaves behind can write elsewhere."""
    secret, trace = tmp_path / 'secret', tmp_path / 'trace'
    secret.write_text('secret')
    install = tmp_path / 'install'
    install.mkdir()
    program = install / 'codeql'
    program.write_text(
        '#!/bin/sh\n'
        f'echo now > {trace}\n'
        f'(setsid sh -c "sleep 1; echo later > {trace}" > /dev/null 2>&1 &)\n'
        f'cat {secret} 2> /dev/null && exit 1\n'
        'echo "CodeQL command-line toolchain release 2.20.1."\n')
    program.chmod(0o755)
    link = tmp_path / 'codeql'
    link.symlink_to(program)
    version = version_probe.read_codeql_version(str(link))
    # Without a view of its own the program may be refused, but never runs unprotected.
    assert version == '2.20.1' or (version is None and not sandbox.check_mount_available())
    time.sleep(2)
    assert not trace.exists()


def test_a_sandbox_that_cannot_be_built_leaves_the_version_unknown(tmp_path, monkeypatch):
    """A setup failure never crashes the scan and never runs CodeQL unsandboxed."""
    from core.sandbox import SandboxSetupError
    binary = tmp_path / 'codeql'
    binary.write_text('#!/bin/sh\necho "CodeQL command-line toolchain release 2.20.1."\n')
    binary.chmod(0o755)
    def refuse(*_args, **_kwargs):
        raise SandboxSetupError('no landlock here')
    monkeypatch.setattr(sandbox, 'run', refuse)
    assert version_probe.read_codeql_version(str(binary)) is None


@pytest.mark.parametrize('consumer', [DatabaseManager, QueryRunner])
def test_a_named_installer_is_not_started(tmp_path, monkeypatch, consumer):
    trace = tmp_path / 'trace'
    for folder in ('named', 'found'):
        program = tmp_path / folder / 'raptor-codeql-bootstrap'
        program.parent.mkdir()
        program.write_text(f'#!/bin/sh\necho {folder} >> {trace}\necho /bin/true\n')
        program.chmod(0o755)
    monkeypatch.setenv('CODEQL_CLI', str(tmp_path / 'found/raptor-codeql-bootstrap'))
    with pytest.raises(ValueError, match='Leave out --codeql-cli'):
        consumer(codeql_cli=str(tmp_path / 'named/raptor-codeql-bootstrap'))
    assert not trace.exists()
    assert consumer().codeql_cli == os.path.realpath('/bin/true')
    assert trace.read_text() == 'found\n'


def test_failed_probe_banner_is_not_a_usable_version(binary, monkeypatch):
    monkeypatch.setattr(sandbox, 'run', lambda command, **kwargs:
        subprocess.CompletedProcess(command, 1,
            stdout='CodeQL command-line toolchain release 9.0.0.\n', stderr='failed'))
    assert version_probe.read_codeql_version(str(binary)) is None


def test_missing_cli_has_no_version_and_does_not_probe(monkeypatch):
    manager = DatabaseManager.__new__(DatabaseManager)
    manager.codeql_cli = None
    read = Mock(side_effect=AssertionError("missing CLI must not be executed"))
    monkeypatch.setattr(version_probe, 'read_codeql_version', read)
    assert manager.get_codeql_version() is None
    read.assert_not_called()
