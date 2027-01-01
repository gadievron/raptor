"""Retroactive summary CLI bounds human metadata without changing stored records."""
import errno
import json
import os

import pytest

from core.sandbox import evidence, summary
from core.testing.state_isolation import pin_user_state_dirs
from core.security.log_sanitisation import sanitise_for_terminal

pytestmark = pytest.mark.skipif(os.name != 'posix', reason='requires POSIX control-character filenames')
CONTROL = 'owned-\x1b[31m\r\x85\u202e'


@pytest.fixture(autouse=True)
def owned_state(tmp_path):
    with pytest.MonkeyPatch.context() as monkeypatch:
        pin_user_state_dirs(monkeypatch, tmp_path / 'state')
        monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'xdg'))
        yield


@pytest.fixture
def monkeypatch(owned_state):
    """Undo body patches before restoring the file-owned state."""
    with pytest.MonkeyPatch.context() as patch:
        yield patch


def _source(run, kind='write'):
    path = evidence.evidence_write_path(run, summary.DENIALS_FILE)
    path.parent.mkdir(mode=0o700, parents=True)
    path.write_text(json.dumps({'type': kind, 'path': '/tmp/owned'}) + '\n')


def _safe(text):
    for value in ('\x1b', '\r', '\x85', '\u202e'):
        assert value not in text
    assert 'owned-' in text


@pytest.mark.parametrize('branch,code', [('missing', 1), ('empty', 0), ('written', 0)],
                         ids=['missing', 'empty', 'written'])
def test_single_run_directory_metadata_is_escaped(tmp_path, capsys, branch, code):
    run = tmp_path / CONTROL
    if branch != 'missing':
        run.mkdir(mode=0o700)
    if branch == 'written':
        _source(run)
    assert summary._cli_main([str(run)]) == code
    output = capsys.readouterr()
    _safe(output.out + output.err)
    if branch == 'written':
        result = json.loads((run / summary.SUMMARY_FILE).read_text())
        assert result['total_denials'] == 1
        assert result['run_dir'] == str(run)
        assert result['by_type'] == {'write': 1}


@pytest.mark.parametrize('position', ['project', 'child'])
def test_sweep_directory_metadata_is_escaped(tmp_path, capsys, position):
    project = tmp_path / (CONTROL if position == 'project' else 'project')
    run = project / (CONTROL if position == 'child' else 'run')
    _source(run)
    assert summary._cli_main(['--sweep', str(project)]) == 0
    _safe(capsys.readouterr().out)
    result = json.loads((run / summary.SUMMARY_FILE).read_text())
    assert result['total_denials'] == 1
    assert result['run_dir'] == str(run)


def test_sweep_listing_error_escapes_exception_metadata(tmp_path, monkeypatch, capsys):
    class OwnedListingPath(type(tmp_path)):
        def iterdir(self):
            raise OSError(errno.EIO, CONTROL)
    monkeypatch.setattr(summary, 'Path', OwnedListingPath)
    assert summary._cli_main(['--sweep', str(tmp_path)]) == 1
    _safe(capsys.readouterr().err)


def test_type_breakdown_is_bounded_but_stored_data_is_complete(tmp_path, capsys):
    run = tmp_path / 'run'
    label = 'future-' + 'x' * 5000
    _source(run, label)
    assert summary._cli_main([str(run)]) == 0
    output = capsys.readouterr().out
    assert len(output) < 1500
    assert '...[+' in output
    result = json.loads((run / summary.SUMMARY_FILE).read_text())
    assert result['by_type'] == {label: 1}
    assert result['denials'][0]['type'] == label


def test_plain_output_preserves_existing_breakdown(tmp_path, capsys):
    run = tmp_path / 'run'
    _source(run)
    assert summary._cli_main([str(run)]) == 0
    output = capsys.readouterr().out
    expected_path = sanitise_for_terminal(str(run / summary.SUMMARY_FILE))
    assert output == "Wrote " + expected_path + " (1 denials, by_type={'write': 1})\n"
    persisted = json.loads((run / summary.SUMMARY_FILE).read_text())
    assert persisted['run_dir'] == str(run)
    assert persisted['total_denials'] == 1
    assert persisted['by_type'] == {'write': 1}
