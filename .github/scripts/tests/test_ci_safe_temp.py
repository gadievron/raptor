"""Finite Linux CI temporary-placement controls; no key or native backend use."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest import mock

import pytest

@unittest.skipUnless(sys.platform == 'linux', 'Linux descriptor/mount placement contract')
class CITemporaryDirectories(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path=Path(__file__).resolve().parents[1]/'ci_safe_temp.py'
        spec=importlib.util.spec_from_file_location('_ci_safe_temp_control',path)
        cls.H=importlib.util.module_from_spec(spec);spec.loader.exec_module(cls.H)
    def setUp(self):
        self.context={'GITHUB_RUN_ID':'placement-control','GITHUB_RUN_ATTEMPT':'1','GITHUB_JOB':'unit'}
        parent=os.environ.get('RAPTOR_CI_TEMP_PARENT') or os.environ.get('XDG_RUNTIME_DIR') or os.environ['HOME']
        # A Linux host without an eligible real parent must fail honestly, not skip or fake filesystem identity.
        self.root=self.H.create_root(parent,self.context)
        self.addCleanup(shutil.rmtree,self.root)
    def test_real_private_roots_and_ownership_record(self):
        self.assertEqual(self.root.stat().st_mode&0o777,0o700)
        self.assertEqual(self.root.stat().st_uid,os.geteuid())
        for name in ('tmp','pytest'):self.assertEqual((self.root/name).stat().st_mode&0o777,0o700)
        record=json.loads((self.root/self.H.MARKER).read_text());self.assertEqual(record['context'],self.context)
        self.assertEqual(record['root_identity'],self.H.identity(self.root.stat()))
    def test_only_temp_environment_is_published(self):
        envfile=self.root/'env';envfile.write_bytes(b'UNCHANGED=kept\n')
        self.H.publish_environment(envfile,self.root)
        values=dict(line.split('=',1) for line in envfile.read_text().splitlines())
        self.assertEqual(values,{'UNCHANGED':'kept','RAPTOR_CI_TEMP_ROOT':str(self.root),'TMPDIR':str(self.root/'tmp'),'PYTEST_DEBUG_TEMPROOT':str(self.root/'pytest')})
        self.assertNotIn('PYTEST_ADDOPTS',values);self.assertNotIn('PYTHONDONTWRITEBYTECODE',values)
    def test_no_site_interpreter_observes_admitted_tmp_before_registry_lookup(self):
        envfile=self.root/'env';envfile.write_bytes(b'');self.H.publish_environment(envfile,self.root)
        env=dict(os.environ);env.update(dict(line.split('=',1) for line in envfile.read_text().splitlines()))
        child=subprocess.run([sys.executable,'-I','-S','-B','-c','import json,os,tempfile;print(json.dumps([os.environ["TMPDIR"],tempfile.gettempdir()]))'],env=env,capture_output=True,text=True,check=True,timeout=10)
        self.assertEqual(json.loads(child.stdout),[str(self.root/'tmp'),str(self.root/'tmp')])
    def test_group_writable_ancestor_is_refused(self):
        unsafe=self.root/'unsafe';old=os.umask(0)
        try:unsafe.mkdir(mode=0o777)
        finally:os.umask(old)
        with self.assertRaises(self.H.AdmissionError):self.H.create_root(unsafe,self.context)
        self.assertEqual(list(unsafe.iterdir()),[])
    def test_symlink_parent_is_refused(self):
        alias=self.root/'alias';alias.symlink_to(self.root/'tmp',target_is_directory=True)
        with self.assertRaises(OSError):self.H.create_root(alias,self.context)
        self.assertTrue(alias.is_symlink())
    def test_nonlocal_filesystem_refusal_cannot_be_bypassed(self):
        with mock.patch.object(self.H,'LOCAL_FS',frozenset()):
            with self.assertRaises(self.H.AdmissionError):self.H.create_root(self.root,self.context)
    def test_collision_never_removes_preexisting_directory(self):
        name='raptor-ci-'+str(os.getpid())+'-'+'00'*8;existing=self.root/name;existing.mkdir()
        with mock.patch.object(self.H.os,'urandom',return_value=b'\0'*8):
            with self.assertRaises(FileExistsError):self.H.create_root(self.root,self.context)
        self.assertTrue(existing.is_dir())
    def test_environment_symlink_is_refused(self):
        target=self.root/'target';target.write_bytes(b'unchanged');alias=self.root/'env';alias.symlink_to(target)
        with self.assertRaises(self.H.AdmissionError):self.H.publish_environment(alias,self.root)
        self.assertEqual(target.read_bytes(),b'unchanged')
    def test_invalid_parent_does_not_change_permissions(self):
        before=self.root.stat().st_mode
        with self.assertRaises(self.H.AdmissionError):self.H.create_root(Path('relative'),self.context)
        self.assertEqual(self.root.stat().st_mode,before)
    def test_setup_failure_retains_owned_tree_and_primary(self):
        before={p.name for p in self.root.iterdir()}
        failure=OSError('controlled creation failure')
        original=self.H.os.mkdir
        def fail_child(name,*args,**kwargs):
            if name=='pytest':raise failure
            return original(name,*args,**kwargs)
        with mock.patch.object(self.H.os,'mkdir',side_effect=fail_child):
            with self.assertRaises(OSError) as caught:self.H.create_root(self.root,self.context)
        self.assertIs(caught.exception,failure)
        added={p.name for p in self.root.iterdir()}-before;self.assertEqual(len(added),1)
        partial=self.root/next(iter(added));self.assertTrue((partial/'tmp').is_dir())
    def test_isolated_bootstrap_publishes_without_tempfile_or_site_initialization(self):
        envfile=self.root/'env';envfile.write_bytes(b'')
        env=dict(os.environ,**self.context)
        helper=Path(self.H.__file__)
        child=subprocess.run([sys.executable,'-I','-S','-B',str(helper),'--parent',str(self.root),'--env-file',str(envfile)],env=env,capture_output=True,text=True,check=True,timeout=10)
        created=Path(json.loads(child.stdout)['root'])
        self.assertTrue(created.is_relative_to(self.root));self.assertIn('TMPDIR=',envfile.read_text())
    def test_protected_interruption_is_not_turned_into_parent_fallback(self):
        with mock.patch.object(self.H.os,'mkdir',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):self.H.create_root(self.root,self.context)

    def test_mount_witness_uses_open_descriptor_not_same_path_record(self):
        fd=self.H.existing_directory(self.root,owned=True)
        try:
            actual=self.H.local_mount(fd)
            original=Path.read_text
            def extra_same_path(path,*args,**kwargs):
                raw=original(path,*args,**kwargs)
                if str(path)=='/proc/self/mountinfo':
                    # A different mount ID with the same textual mountpoint cannot replace this FD's mount.
                    raw=raw.rstrip('\n')+'\n999999 1 0:0 / '+actual['mountpoint']+' rw - refusedfs none rw\n'
                return raw
            with mock.patch.object(Path,'read_text',extra_same_path):self.assertEqual(self.H.local_mount(fd),actual)
        finally:os.close(fd)
    def test_mount_descriptor_device_mismatch_is_refused(self):
        fd=self.H.existing_directory(self.root,owned=True)
        try:
            actual=self.H.local_mount(fd);original=Path.read_text
            def wrong_device(path,*args,**kwargs):
                raw=original(path,*args,**kwargs)
                if str(path)=='/proc/self/mountinfo':
                    rows=[]
                    for line in raw.splitlines():
                        fields=line.split()
                        if fields[0]==str(actual['mount_id']):fields[2]='999999:999999';line=' '.join(fields)
                        rows.append(line)
                    raw='\n'.join(rows)
                return raw
            with mock.patch.object(Path,'read_text',wrong_device):
                with self.assertRaises(self.H.AdmissionError):self.H.local_mount(fd)
        finally:os.close(fd)
    def test_mount_lookup_failure_is_not_path_fallback(self):
        fd=self.H.existing_directory(self.root,owned=True)
        try:
            failure=PermissionError('controlled mount lookup refusal')
            with mock.patch.object(Path,'read_text',side_effect=failure):
                with self.assertRaises(PermissionError) as caught:self.H.local_mount(fd)
            self.assertIs(caught.exception,failure)
        finally:os.close(fd)


# Free-standing controls never enter the original root-creation class.
def _parent_provider_source():
    import yaml
    action = Path(__file__).resolve().parents[2] / 'actions/ci-safe-temp/action.yml'
    data = yaml.safe_load(action.read_text())
    runs = [step['run'] for step in data['runs']['steps']
            if isinstance(step.get('run'), str) and 'ci_safe_temp.py' in step['run']]
    assert len(runs) == 1
    marker = "<<'PY_PARENT'\n"
    assert runs[0].count(marker) == 1
    provider, tail = runs[0].split(marker, 1)[1].split('\nPY_PARENT\n', 1)
    assert tail.strip()
    return runs[0], provider


def _evaluate_parent_locator(environ, *, home='/home/owned-account', account_error=None):
    import contextlib
    import io
    from types import ModuleType, SimpleNamespace
    _, provider = _parent_provider_source()
    account = ModuleType('pwd')
    lookup = mock.Mock(return_value=SimpleNamespace(pw_dir=home), side_effect=account_error)
    setattr(account, 'getpwuid', lookup)
    uid = mock.Mock(return_value=6042)
    provider_os = ModuleType('os')
    setattr(provider_os, 'environ', dict(environ))
    setattr(provider_os, 'geteuid', uid)
    stdout, stderr = io.StringIO(), io.StringIO()
    status = 0
    # Actual locator, inert account/env modules; no host lookup/helper/admission.
    with mock.patch.dict(sys.modules, {'os': provider_os, 'pwd': account}), \
            contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        try:
            exec(compile(provider, '<owned-action-parent-locator>', 'exec'), {})
        except SystemExit as error:
            status = error.code if isinstance(error.code, int) else 1
    return status, stdout.getvalue(), lookup, uid


@pytest.mark.parametrize('parent', ['/home/owned image parent', '/runner/owned'])
def test_explicit_parent_locator_precedes_account_home(parent):
    status, output, lookup, uid = _evaluate_parent_locator({
        'RAPTOR_CI_TEMP_PARENT': parent, 'HOME': '/run/ignored-home',
        'XDG_RUNTIME_DIR': '/run/ignored-runtime',
    })
    assert status == 0 and output == parent + '\n'
    lookup.assert_not_called()
    uid.assert_not_called()


def test_parent_locator_uses_effective_account_home_not_environment():
    status, output, lookup, uid = _evaluate_parent_locator({
        'HOME': '/home/unrelated-environment', 'XDG_RUNTIME_DIR': '/run/ignored-runtime',
    })
    assert status == 0 and output == '/home/owned-account\n'
    uid.assert_called_once_with()
    lookup.assert_called_once_with(6042)


@pytest.mark.parametrize('parent', [
    '', 'relative', '/run', '/run/user/6042', '/home/x\n', '/home/x\r',
    '/home/x\0bad', '//home/x', '/home/./x', '/home/../x',
])
def test_invalid_explicit_parent_refuses_without_account_fallback(parent):
    status, output, lookup, uid = _evaluate_parent_locator({'RAPTOR_CI_TEMP_PARENT': parent})
    assert status != 0 and output == ''
    lookup.assert_not_called()
    uid.assert_not_called()


@pytest.mark.parametrize('home', ['', None])
def test_missing_account_parent_locator_refuses(home):
    status, output, lookup, uid = _evaluate_parent_locator({}, home=home)
    assert status != 0 and output == ''
    uid.assert_called_once_with()
    lookup.assert_called_once_with(6042)


@pytest.mark.parametrize('failure', [KeyError('owned missing account'), OSError('owned account failure')])
def test_account_lookup_failure_does_not_invent_parent(failure):
    status, output, lookup, _ = _evaluate_parent_locator({}, account_error=failure)
    assert status != 0 and output == ''
    lookup.assert_called_once_with(6042)


def _owned_parent_action_command(tmp_path, mode):
    import shlex
    import textwrap
    run, provider = _parent_provider_source()
    trace = tmp_path / 'argv.jsonl'
    stub = tmp_path / 'owned_command.py'
    action = tmp_path / 'action with spaces'
    envfile = tmp_path / 'job environment'
    parent = '/home/owned image parent'
    helper = str(action) + '/../../scripts/ci_safe_temp.py'
    stub.write_text(textwrap.dedent("""
        import json, os, sys
        from pathlib import Path
        args = sys.argv[1:]
        row = {'args': args}
        if args == ['-I', '-S', '-B', '-']:
            row['stdin'] = sys.stdin.read()
            with Path(os.environ['OWNED_TRACE']).open('a') as trace:
                trace.write(json.dumps(row) + '\\n')
            if os.environ['OWNED_MODE'] == 'locator-failure':
                raise SystemExit(7)
            print(os.environ['OWNED_PARENT'])
        else:
            assert args == [
                '-I', '-S', '-B', os.environ['OWNED_HELPER'],
                '--env-file', os.environ['GITHUB_ENV'],
                '--parent', os.environ['OWNED_PARENT'],
            ], 'unexpected helper argv'
            with Path(os.environ['OWNED_TRACE']).open('a') as trace:
                trace.write(json.dumps(row) + '\\n')
            raise SystemExit(19 if os.environ['OWNED_MODE'] == 'helper-refusal' else 0)
    """))
    # Owned shell function only: no chmod, helper, real lookup or job identity.
    harness = ('python3() { ' + shlex.quote(sys.executable) + ' -I -S -B '
               + shlex.quote(str(stub)) + ' "$@"; }\n' + run)
    result = subprocess.run(
        ['/bin/bash', '--noprofile', '--norc', '-c', harness],
        cwd=tmp_path, capture_output=True, text=True, timeout=10,
        env={'PATH': os.defpath, 'GITHUB_ACTION_PATH': str(action),
             'GITHUB_ENV': str(envfile), 'OWNED_TRACE': str(trace),
             'OWNED_MODE': mode, 'OWNED_PARENT': parent, 'OWNED_HELPER': helper},
    )
    rows = [json.loads(line) for line in trace.read_text().splitlines()]
    return result, rows, provider, helper, envfile, parent


@pytest.mark.parametrize('mode,expected', [('success', 0), ('locator-failure', 7), ('helper-refusal', 19)])
def test_action_passes_isolated_parent_argv_and_preserves_refusal(tmp_path, mode, expected):
    result, calls, provider, helper, envfile, parent = _owned_parent_action_command(tmp_path, mode)
    assert result.returncode == expected, result.stdout + result.stderr
    assert calls[0] == {'args': ['-I', '-S', '-B', '-'], 'stdin': provider + '\n'}
    if mode == 'locator-failure':
        assert len(calls) == 1
    else:
        assert calls[1:] == [{'args': ['-I', '-S', '-B', helper, '--env-file', str(envfile),
                                     '--parent', parent]}]


def test_image_parent_declaration_restores_existing_workdir():
    path = Path(__file__).resolve().parents[2] / 'docker/ci-deps.Dockerfile'
    declarations = [line.strip() for line in path.read_text().splitlines()
                    if line.strip().startswith(('WORKDIR ', 'ENV RAPTOR_CI_TEMP_PARENT='))]
    assert declarations == [
        'WORKDIR /home/raptor-ci-temp',
        'ENV RAPTOR_CI_TEMP_PARENT=/home/raptor-ci-temp',
        'WORKDIR /opt/raptor-ci',
    ]


def test_image_caller_passes_declared_parent_to_existing_action():
    import yaml
    path = Path(__file__).resolve().parents[2] / 'workflows/_tier.yml'
    data = yaml.safe_load(path.read_text())
    owners = [step for step in data['jobs']['image']['steps']
              if step.get('uses') == './.github/actions/ci-safe-temp']
    assert len(owners) == 1
    assert owners[0]['env']['RAPTOR_CI_TEMP_PARENT'] == '/home/raptor-ci-temp'
