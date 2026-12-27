"""Owned child DATA only; no real registered case runs."""
import importlib.util
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import patch
import pytest

NODE = 'packages/zkpox/tests/test_reproduce.py::test_replay_uses_run_untrusted_with_hardened_defaults'
OTHER = 'owned::other'
FAKE = r'''import os,sys,json
from pathlib import Path
import xml.etree.ElementTree as ET
a=sys.argv[1:];assert a[:4]==['-I','-B','-m','pytest']
nodes=a[4:a.index('-o')];fresh=os.environ['OWNED_NODE'] in nodes
mode=os.environ['OWNED_MODE'] if fresh else 'success'
code=7 if mode=='nonzero' else int(os.environ['OWNED_BULK']) if not fresh else 0
with open(os.environ['OWNED_LOG'],'a') as f:f.write(json.dumps({'pid':os.getpid(),'nodes':nodes,'args':a,'env':{k:os.environ.get(k) for k in ['HOME','TMPDIR','RAPTOR_OUT_DIR','RAPTOR_REGISTRY_HOME','RAPTOR_MAX_TEST_SECONDS','PYTEST_ADDOPTS','PYTEST_PLUGINS','PYTHONPATH']}})+'\n')
p=next(x.split('=',1)[1] for x in a if x.startswith('--junitxml='))
if mode!='missing':
 root=ET.Element('testsuite')
 if mode!='zero':
  for n in nodes:
   m,name=n.split('::');c=ET.SubElement(root,'testcase',classname=m.removesuffix('.py').replace('/','.'),name='wrong' if mode=='wrong' else name)
   if mode in ['skipped','failure','error']:ET.SubElement(c,mode)
   if mode=='duplicate':ET.SubElement(root,'testcase',dict(c.attrib))
 ET.ElementTree(root).write(p)
raise SystemExit(code)
'''


def exercise(tmp_path, monkeypatch, selection, mode='success', status=0, listing=False):
    scripts = Path(__file__).resolve().parents[1] / 'scripts'
    with patch.object(sys, 'path', [str(scripts), *sys.path]):
        spec = importlib.util.spec_from_file_location('owned_wrapper_runner', scripts / 'run_sandbox_wrapper_tests.py')
        assert spec is not None and spec.loader is not None
        runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)
    monkeypatch.setattr(runner, 'load_registry', lambda: {'wrappers': [{'contracts': [NODE, OTHER]}], 'native': []})
    monkeypatch.setattr(runner, 'registry_errors', lambda *_: [])
    binary = tmp_path / 'python'
    binary.write_text('#!' + sys.executable + '\n' + FAKE)
    binary.chmod(0o700)
    log = tmp_path / 'children'
    env = dict(os.environ, OWNED_NODE=NODE, OWNED_MODE=mode, OWNED_BULK=str(status), OWNED_LOG=str(log), PYTEST_ADDOPTS='owned', PYTEST_PLUGINS='owned', PYTHONPATH='owned')
    monkeypatch.setattr(runner, 'os', SimpleNamespace(**(vars(os) | {'environ': env})))
    monkeypatch.setattr(runner, 'sys', SimpleNamespace(**(vars(sys) | {'executable': str(binary), 'platform': 'linux'})))
    argv = ['owned', '--lane', 'contracts', '--jobs', '2', '--report-dir', str(tmp_path / 'reports')]
    if selection is not None:
        argv += ['--selection-json', json.dumps({'platform': 'linux', 'contracts': selection, 'families': [], 'full': False})]
    if listing:
        argv += ['--list']
    monkeypatch.setattr(sys, 'argv', argv)
    result = runner.main()
    return result, [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else [], tmp_path / 'reports'


@pytest.mark.parametrize('selection', [None, [NODE], [NODE, OTHER], [OTHER]])
def test_selection_pid_flags_environment_and_cleanup(tmp_path, monkeypatch, selection):
    result, calls, reports = exercise(tmp_path, monkeypatch, selection)
    assert result == 0
    assert [c['nodes'] for c in calls] == ([[NODE], [OTHER]] if selection is None or selection == [NODE, OTHER] else [selection])
    assert len({c['pid'] for c in calls}) == len(calls)
    for c in calls:
        assert c['args'][:4] == ['-I', '-B', '-m', 'pytest']
        assert c['env']['RAPTOR_MAX_TEST_SECONDS'] == ''
        assert all(c['env'][k] is None for k in ['PYTEST_ADDOPTS', 'PYTEST_PLUGINS', 'PYTHONPATH'])
        assert all(not Path(c['env'][k]).exists() for k in ['HOME', 'TMPDIR', 'RAPTOR_OUT_DIR', 'RAPTOR_REGISTRY_HOME'])
        if c['nodes'] == [NODE]:
            assert c['args'][-2:] == ['-n', '0']
            assert c['pid'] == int((reports / 'contracts-replay-fresh.pid').read_text())


@pytest.mark.parametrize('mode', ['skipped', 'failure', 'error', 'missing', 'zero', 'wrong', 'duplicate', 'nonzero'])
def test_refusal_retains_residual_batch(tmp_path, monkeypatch, mode):
    result, calls, reports = exercise(tmp_path, monkeypatch, [NODE, OTHER], mode)
    assert result != 0 and [c['nodes'] for c in calls] == [[NODE], [OTHER]]
    assert (reports / 'contracts.xml').is_file()
    if mode == 'nonzero':
        assert result == 7


@pytest.mark.parametrize('status', [2, 5])
def test_residual_status_preserved(tmp_path, monkeypatch, status):
    result, calls, _ = exercise(tmp_path, monkeypatch, [NODE, OTHER], status=status)
    assert result == status and len(calls) == 2


def test_list_is_readonly(tmp_path, monkeypatch, capsys):
    result, calls, report = exercise(tmp_path, monkeypatch, [NODE, OTHER], listing=True)
    assert result == 0 and not calls and not report.exists()
    assert [x['family'] for x in json.loads(capsys.readouterr().out)['selected']] == ['contracts-replay-fresh', 'contracts']


@pytest.mark.parametrize('field', ['contracts', 'families'])
@pytest.mark.parametrize('value', [None, 'not-a-list', {'not': 'a-list'}, [1], ['owned::other', 'owned::other']])
def test_malformed_selection_lists_refuse_without_fallback(field, value):
    scripts = Path(__file__).resolve().parents[1] / 'scripts'
    with patch.object(sys, 'path', [str(scripts), *sys.path]):
        spec = importlib.util.spec_from_file_location('owned_selection_runner', scripts / 'run_sandbox_wrapper_tests.py')
        assert spec is not None and spec.loader is not None
        runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)
    registry = {'wrappers': [{'contracts': [OTHER]}], 'native': []}
    selection = {'platform': 'linux', 'contracts': [OTHER], 'families': [], 'full': False}
    selection[field] = value
    with pytest.raises(ValueError):
        runner.selected_targets(registry, selection, 'linux')
