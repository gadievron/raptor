"""Known-material planning is not namespace capability or launch authority."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

from core.sandbox.context import _context_mount_attempt
from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env


def _unexpected_probe():
    raise AssertionError('privileged helper probe entered')


def test_known_material_selects_guarded_own_id_attempt():
    assert _context_mount_attempt(True, True, True, _unexpected_probe)


@pytest.mark.parametrize('enabled,shape', [(False, True), (True, False), (False, False)])
def test_missing_backend_or_shape_remains_unavailable(enabled, shape):
    assert not _context_mount_attempt(enabled, shape, True, _unexpected_probe)


@pytest.mark.parametrize('verdict', [False, True])
def test_unowned_mapping_preserves_original_probe(verdict):
    calls = []

    def probe():
        calls.append(True)
        return verdict

    assert _context_mount_attempt(True, True, False, probe) is verdict
    assert calls == [True]


def test_original_probe_exception_is_not_capability():
    failure = OSError('ordinary helper unavailable')

    def probe():
        raise failure

    with pytest.raises(OSError) as caught:
        _context_mount_attempt(True, True, False, probe)
    assert caught.value is failure


_WORKER = r'''
import json, os, sys
from pathlib import Path
root, fixture, mode = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
sys.path.insert(0, str(root))
for name in ('home', 'data', 'config'):
    (fixture/name).mkdir(mode=0o700)
models=fixture/'config/models.json'
models.write_bytes(b'{}\n'); models.chmod(0o600)
os.environ.update(HOME=str(fixture/'home'), XDG_DATA_HOME=str(fixture/'data'), RAPTOR_CONFIG=str(models))
from core.security import mac_key as mac
assert Path(mac.__file__).resolve()==root/'core/security/mac_key.py'
assert not mac._NORMAL_DENIAL_RECORDS and mac._NORMAL_METADATA_SCOPE is None
assert not mac._NORMAL_DENIAL_FAILURE and mac._NORMAL_DENIAL_ACTIVE is None
assert mac._normal_key_context_mount_required() is False
key=fixture/'key'; key.write_bytes(b'K'*32); key.chmod(0o600)
if sys.platform != 'linux':
    if mode=='dirty':
        assert mac._normal_call_original_reader(key, lambda path:b'K'*32)==b'K'*32
    elif mode in ('known', 'active'):
        assert mac.read_existing_key(key,key_len=32,warn=lambda *args:None)==b'K'*32
    else:
        assert mode=='empty'
    # Ordinary unowned reads are not process-lifetime protection on this host.
    assert not mac._NORMAL_DENIAL_RECORDS and not mac._NORMAL_DENIAL_FAILURE
    assert not mac._NORMAL_DENIAL_SEALED and not mac._NORMAL_DENIAL_PREPARING
    assert mac._normal_key_context_mount_required() is False
    if mode=='active':
        try:
            with mac.normal_key_launch_epoch():
                raise AssertionError('Linux-only protected epoch admitted')
        except mac.ExistingKeyRefused as error:
            assert str(error)=='process key launch protection requires Linux'
        else:
            raise AssertionError('Linux-only protected epoch did not refuse')
else:
    if mode=='dirty':
        try:
            mac._normal_call_original_reader(key, lambda path:b'K'*32)
        except mac.ExistingKeyRefused:
            pass
        assert mac._NORMAL_DENIAL_FAILURE is True
        try:
            mac._normal_key_context_mount_required()
        except mac.ExistingKeyRefused:
            pass
        else:
            raise AssertionError('dirty context planning was admitted')
        assert mac._NORMAL_DENIAL_FAILURE is True
    elif mode in ('known', 'active'):
        assert mac.read_existing_key(key,key_len=32,warn=lambda *args:None)==b'K'*32
        before=(tuple(mac._NORMAL_DENIAL_RECORDS),mac._NORMAL_DENIAL_SEALED,mac._NORMAL_DENIAL_FAILURE)
        if mode=='active':
            with mac.normal_key_launch_epoch() as epoch:
                assert mac._NORMAL_DENIAL_ACTIVE is epoch
                assert mac._normal_key_context_mount_required() is True
                assert mac._NORMAL_DENIAL_ACTIVE is epoch
        else:
            assert mac._normal_key_context_mount_required() is True
            assert before==(tuple(mac._NORMAL_DENIAL_RECORDS),mac._NORMAL_DENIAL_SEALED,mac._NORMAL_DENIAL_FAILURE)
        assert not mac._NORMAL_DENIAL_SEALED and not mac._NORMAL_DENIAL_FAILURE
    else:
        assert mode=='empty'
        assert mac._normal_key_context_mount_required() is False
assert mac._NORMAL_DENIAL_ACTIVE is None
print(json.dumps({'mode':mode,'ok':True}))
'''


@pytest.mark.parametrize('mode', ['empty', 'known', 'active', 'dirty'])
def test_original_metadata_planning_in_fresh_lifetime(tmp_path, mode):
    root = Path(__file__).resolve().parents[3]
    with standalone_cli_env() as env:
        completed = run_in_process_group(
            [sys.executable, '-B', '-S', '-c', _WORKER, str(root), str(tmp_path), mode],
            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20,
        )
    assert completed.returncode == 0, completed.stderr.decode('utf-8', 'replace')
    assert json.loads(completed.stdout) == {'mode': mode, 'ok': True}
