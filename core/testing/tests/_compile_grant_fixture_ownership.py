import argparse, ast, hashlib, json, shutil, sys, tempfile
from pathlib import Path

if sys.platform == 'win32':
    from pathlib import WindowsPath as _ConcretePath
else:
    from pathlib import PosixPath as _ConcretePath

assert _ConcretePath is type(Path())
from types import SimpleNamespace
parser=argparse.ArgumentParser()
parser.add_argument('root',type=Path)
parser.add_argument('scenario',choices=('error','interrupt','success'))
parser.add_argument('expect',choices=('candidate',))
parser.add_argument('output',type=Path)
a = parser.parse_args()
attempts: list[str] = []
def audit(event, values):
    if event.startswith(('subprocess.','socket.','ctypes.dlopen','ctypes.dlsym')) or event in {'os.system','os.fork','os.forkpty','os.posix_spawn','os.exec','pty.spawn'}:
        attempts.append(event);raise PermissionError(event)
sys.addaudithook(audit)

# Only the fixed catalogue beside this child can approve the input file.
def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate launch catalogue field")
    return fields


source_name = "core/audit/tests/test_dark_verify.py"
p = a.root / source_name
b = p.read_bytes()
catalogue = Path(__file__).resolve().with_name("data") / "cli_launch_contracts.json"
reviewed = json.loads(
    catalogue.read_text(encoding="utf-8"), object_pairs_hook=_unique_fields,
)["sources"][source_name]
assert hashlib.sha256(b).hexdigest() == reviewed

# Keep the fixture itself under separate review before dropping its decorator.
_expected_fixture = r"""    @pytest.fixture()
    def dirs(self, tmp_path):
        from core.run.workdir import exec_workdir
        work_dir = Path(tempfile.mkdtemp(
            prefix="raptor_dark_test_", dir=exec_workdir()))
        try:
            target = tmp_path / "target"
            target.mkdir()
            (target / "src.c").write_text("int x;\n", encoding="utf-8")
            yield work_dir, target
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)
"""
owner, = [c for c in ast.parse(b).body
          if isinstance(c, ast.ClassDef) and c.name == 'TestSandboxedCompileWriteGrants']
m, = [n for n in owner.body if isinstance(n, ast.FunctionDef) and n.name == 'dirs']
assert len(m.decorator_list) == 1 and isinstance(m.body[0], ast.ImportFrom)
assert m.end_lineno is not None
assert b''.join(b.splitlines(keepends=True)[m.decorator_list[0].lineno - 1:m.end_lineno]) == _expected_fixture.encode()
m.decorator_list=[];m.body=m.body[1:]
owned: list[Path] = []
removed: list[str] = []
mkdirs: list[str] = []
primary=KeyboardInterrupt('owned target setup interruption') if a.scenario=='interrupt' else OSError('owned target setup refusal')
outer=Path(tempfile.mkdtemp(prefix='owned-compile-fixture-'))
class OwnedPath(_ConcretePath):
    def mkdir(self,*args,**kwargs):
        assert Path(self)==outer/'target'
        Path.mkdir(self,*args,**kwargs);mkdirs.append(str(self))
        if a.scenario!='success':raise primary
def allocate(*args,**kwargs):
    assert not owned and Path(kwargs['dir'])==outer
    name=tempfile.mkdtemp(*args,**kwargs);owned.append(Path(name));return name
def remove(path,ignore_errors=False):
    assert len(owned)==1 and Path(path)==owned[0]
    shutil.rmtree(path,ignore_errors=ignore_errors);removed.append(str(path))
ns: dict[str, object] = {'Path':OwnedPath,'tempfile':SimpleNamespace(mkdtemp=allocate),'exec_workdir':lambda:outer,'shutil':SimpleNamespace(rmtree=remove)}
exec(compile(ast.Module(body=[m],type_ignores=[]),str(p),'exec'),ns)
fixture = ns['dirs']
assert callable(fixture)
generator=fixture(None,OwnedPath(outer));caught=None;result=None;yielded=None
try:
    try: yielded=next(generator)
    except BaseException as e:caught=e
    assert len(owned)==len(mkdirs)==1
    if a.scenario=='success':
        assert yielded is not None
        assert caught is None and len(yielded)==2 and Path(yielded[0])==owned[0]
        assert owned[0].is_dir() and (outer/'target/src.c').read_text()=='int x;\n'
        generator.close()
    else:assert caught is primary
    remaining=owned[0].exists()
    assert remaining is (a.expect=='baseline' and a.scenario!='success')
    assert not attempts
    result={'scenario':a.scenario,'expect':a.expect,'primary_identity':caught is primary if caught else None,'work_directory_remaining_before_rescue':remaining,'cleanup_calls':len(removed),'successful_yield_then_close':a.scenario=='success','forbidden_attempts':attempts}
finally:
    generator.close()
    shutil.rmtree(outer)
assert result is not None and not attempts
a.output.write_text(json.dumps(result,indent=2)+'\n')
