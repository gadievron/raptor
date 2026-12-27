"""Shared workflow producer: metadata-only API controls, no network calls."""
import sys
import importlib.util
import json
import os
import shutil
import unittest
from unittest import mock
from pathlib import Path
import subprocess
from unittest.mock import patch

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "ci_changed_files.py"
_original_sys_path = sys.path
try:
    sys.path = [str(Path(__file__).resolve().parents[1]), *_original_sys_path]
    import ci_changed_files as producer

    _expected_tool = (Path(__file__).resolve().parents[1] / "ci_changed_files.py").resolve()
    if producer.__file__ is None or Path(producer.__file__).resolve() != _expected_tool:
        raise ImportError("ci_changed_files resolved outside the repository")
    if (producer.__spec__ is None or producer.__spec__.origin is None
            or Path(producer.__spec__.origin).resolve() != _expected_tool):
        raise ImportError("ci_changed_files has a foreign import origin")
finally:
    sys.path = _original_sys_path
assert Path(producer.__file__).resolve() == SCRIPT


def context(event="push", **values):
    env = dict(EVENT=event, REPO="owner/repo", BEFORE="a" * 40,
               AFTER="b" * 40, PR_NUMBER="42", VERIFIED_COMPARE="")
    env.update(values)
    return env


def entries(size, rename=False):
    return [dict(filename=f"core/owned/file_{i}.py",
                 **({"previous_filename": f"core/owned/old_{i}.py"} if rename else {}))
            for i in range(size)]


def test_pr_pages_preserve_names_and_use_read_only_projection(monkeypatch):
    calls = []
    pages = [entries(2, True), [{"filename": "core/owned/space #é.py"}]]

    def gh(*args):
        calls.append(args)
        return "\n".join(json.dumps(page) for page in pages)

    monkeypatch.setattr(producer, "_gh", gh)
    assert producer.changed_files(context("pull_request")) == [
        "core/owned/file_0.py", "core/owned/old_0.py",
        "core/owned/file_1.py", "core/owned/old_1.py", "core/owned/space #é.py",
    ]
    assert calls == [("api", "--paginate", "repos/owner/repo/pulls/42/files?per_page=100", "--jq",
                      "[(. // [])[]? | {filename, previous_filename}]")]


@pytest.mark.parametrize("event,limit", [("push", 300), ("pull_request", 3000)])
@pytest.mark.parametrize("at_cap", [False, True])
def test_caps_count_entries_not_rename_names(monkeypatch, event, limit, at_cap):
    rows = entries(limit if at_cap else limit - 1, True)
    payload = {"files": rows} if event == "push" else rows
    monkeypatch.setattr(producer, "_gh", lambda *args: json.dumps(payload))
    result = producer.changed_files(context(event))
    if at_cap:
        assert result is None
    else:
        assert len(result) == 2 * (limit - 1)


def test_compare_pages_never_escape_cap(monkeypatch):
    monkeypatch.setattr(producer, "_gh", lambda *args: '\n'.join(
        json.dumps({"files": entries(n)}) for n in (200, 100)))
    assert producer.changed_files(context()) is None


@pytest.mark.parametrize("name", ["core/a\nb.py", "core/a\rb.py", "core/a\0b.py", " core/a.py", "core/a.py "])
def test_unrepresentable_name_discards_whole_list(monkeypatch, name):
    monkeypatch.setattr(producer, "_gh", lambda *args: json.dumps({"files": [
        {"filename": "core/owned/first.py"}, {"filename": name},
    ]}))
    assert producer.changed_files(context()) is None


@pytest.mark.parametrize("payload", [[], None, {"files": "wrong"}, {"files": [None]},
    {"files": [{"previous_filename": "old.py"}]}, {"files": [{"filename": "ok.py", "previous_filename": 1}]}])
def test_invalid_metadata_never_publishes_a_prefix(monkeypatch, payload):
    monkeypatch.setattr(producer, "_gh", lambda *args: json.dumps(payload))
    assert producer.changed_files(context()) is None


def test_missing_files_object_keeps_existing_empty_list_fallback(monkeypatch):
    monkeypatch.setattr(producer, "_gh", lambda *args: '{"message":"owned unavailable metadata"}')
    assert producer.changed_files(context()) == []


@pytest.mark.parametrize("event,base", [("schedule", "a" * 40), ("workflow_dispatch", "a" * 40),
    ("merge_group", "a" * 40), ("push", ""), ("push", "0" * 40)])
def test_unknown_scope_does_not_fetch(monkeypatch, event, base):
    monkeypatch.setattr(producer, "_gh", lambda *args: pytest.fail("unexpected API call"))
    env = context(event)
    env["BEFORE"] = base
    assert producer.changed_files(env) is None


@pytest.mark.parametrize("size", [2, 300])
def test_verified_comparison_is_reused_without_fetch(tmp_path, monkeypatch, size):
    path = tmp_path / "verified.json"
    path.write_text(json.dumps({"files": entries(size, True)}))
    env = context()
    env["VERIFIED_COMPARE"] = str(path)
    monkeypatch.setattr(producer, "_gh", lambda *args: pytest.fail("verified response fetched again"))
    result = producer.changed_files(env)
    if size == 300:
        assert result is None
    else:
        assert len(result) == 4


@pytest.fixture
def cli(tmp_path, monkeypatch):
    output = tmp_path / "outputs"
    output.write_text("")
    target = tmp_path / "changed.txt"
    target.write_text("owned stale list")
    for key, value in context().items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    return target, output


def test_cli_success_keeps_names_and_escapes_diagnostic_controls(cli, monkeypatch, capsys):
    target, output = cli
    name = "core/owned/\x1b[31mfile.py"
    monkeypatch.setattr(producer, "_gh", lambda *args: json.dumps({"files": [{"filename": name}]}))
    assert producer.main(["--out", str(target)]) == 0
    assert target.read_text() == name + "\n"
    assert output.read_text() == f"list={target}\n"
    assert "\x1b" not in capsys.readouterr().out


def test_cli_cap_removes_stale_list_without_publishing(cli, monkeypatch):
    target, output = cli
    monkeypatch.setattr(producer, "_gh", lambda *args: json.dumps({"files": entries(300)}))
    assert producer.main(["--out", str(target)]) == 0
    assert not target.exists() and output.read_text() == ""


@pytest.mark.parametrize("kind", ["transport", "parse", "missing-verified"])
def test_cli_failures_remain_failures_without_scoped_output(cli, monkeypatch, kind):
    target, output = cli
    if kind == "missing-verified":
        monkeypatch.setenv("VERIFIED_COMPARE", str(target.parent / "absent.json"))
        monkeypatch.setattr(producer, "_gh", lambda *args: pytest.fail("unexpected retry"))
    elif kind == "parse":
        monkeypatch.setattr(producer, "_gh", lambda *args: "{broken")
    else:
        def stop(*args):
            raise subprocess.CalledProcessError(23, ["owned-gh"])
        monkeypatch.setattr(producer, "_gh", stop)
    assert producer.main(["--out", str(target)]) == (23 if kind == "transport" else 1)
    assert not target.exists() and output.read_text() == ""


@pytest.mark.parametrize("error", [KeyboardInterrupt("owned stop"), SystemExit(17)])
def test_protected_api_stops_propagate_unchanged(cli, monkeypatch, error):
    target, output = cli
    def stop(*args):
        raise error
    monkeypatch.setattr(producer, "_gh", stop)
    with pytest.raises(type(error)) as caught:
        producer.main(["--out", str(target)])
    assert caught.value is error
    assert not target.exists() and output.read_text() == ""


@pytest.mark.parametrize("failure", [False, True])
def test_diagnostic_io_failure_does_not_change_scope_or_primary_status(cli, monkeypatch, failure):
    target, output = cli
    def gh(*args):
        if failure:
            raise subprocess.CalledProcessError(23, ["owned-gh"])
        return json.dumps({"files": entries(1)})
    monkeypatch.setattr(producer, "_gh", gh)
    with patch("builtins.print", side_effect=OSError("owned diagnostic sink refusal")):
        assert producer.main(["--out", str(target)]) == (23 if failure else 0)
    assert target.exists() is (not failure)
    assert ("list=" in output.read_text()) is (not failure)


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

