import argparse, ast, hashlib, json, os, shutil, sys, tempfile
from pathlib import Path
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


source_name = "packages/joern/tests/test_netns_forwarder.py"
p = a.root / source_name
b = p.read_bytes()
catalogue = Path(__file__).resolve().with_name("data") / "cli_launch_contracts.json"
reviewed = json.loads(
    catalogue.read_text(encoding="utf-8"), object_pairs_hook=_unique_fields,
)["sources"][source_name]
assert hashlib.sha256(b).hexdigest() == reviewed

# Keep the fixture itself under separate review before dropping its decorator.
_expected_fixture = r"""@pytest.fixture
def uds_dir():
    # AF_UNIX sun_path is 108 bytes: the socket bound under this dir
    # ("joern.sock") must fit, so a deep TMPDIR (private per-run tmp
    # roots) overflows the bind. Fall back to /tmp when the budget
    # doesn't fit rather than failing on hosts with long TMPDIRs.
    d = tempfile.mkdtemp(prefix="raptor-joern-uds-test-")
    try:
        if len(os.fsencode(os.path.join(d, "joern.sock"))) > 107:
            shutil.rmtree(d, ignore_errors=True)
            d = tempfile.mkdtemp(prefix="raptor-joern-uds-test-", dir="/tmp")
        os.chmod(d, 0o700)
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)
"""
m, = [n for n in ast.parse(b).body if isinstance(n, ast.FunctionDef) and n.name == 'uds_dir']
assert len(m.decorator_list) == 1
assert m.end_lineno is not None
assert b''.join(b.splitlines(keepends=True)[m.decorator_list[0].lineno - 1:m.end_lineno]) == _expected_fixture.encode()
m.decorator_list=[]
owned: list[Path] = []
removed: list[str] = []
modes: list[int] = []
requested: list[str | None] = []
long_root=a.output.parent/('long-uds-parent-'+'x'*100)
long_root.mkdir()
primary=KeyboardInterrupt('owned directory mode interruption') if a.scenario=='interrupt' else OSError('owned directory mode refusal')
def allocate(*args,**kwargs):
    assert not args and kwargs.get('prefix')=='raptor-joern-uds-test-'
    assert set(kwargs)<= {'prefix','dir'} and kwargs.get('dir') in (None,'/tmp') and len(owned)<2
    requested.append(kwargs.get('dir'))
    actual=dict(kwargs)
    if actual.get('dir') is None:actual['dir']=str(long_root)
    name=tempfile.mkdtemp(**actual);owned.append(Path(name))
    return name
def remove(path,ignore_errors=False):
    assert Path(path) in owned
    shutil.rmtree(path,ignore_errors=ignore_errors);removed.append(str(path))
def chmod(path,mode):
    assert Path(path)==owned[-1] and mode==0o700 and not modes
    os.chmod(path,mode);modes.append(mode)
    if a.scenario!='success':raise primary
ns: dict[str, object] = {'tempfile':SimpleNamespace(mkdtemp=allocate),'os':SimpleNamespace(fsencode=os.fsencode,path=os.path,chmod=chmod),'shutil':SimpleNamespace(rmtree=remove)}
exec(compile(ast.Module(body=[m],type_ignores=[]),str(p),'exec'),ns)
fixture = ns['uds_dir']
assert callable(fixture)
generator=fixture();caught=None;result=None;yielded=None
try:
    try:yielded=next(generator)
    except BaseException as e:caught=e
    assert len(owned) in (1,2) and len(modes)==1
    assert len(os.fsencode(os.path.join(str(owned[0]),'joern.sock')))>107
    assert len(owned)==2 and requested==[None,'/tmp']
    assert not owned[0].exists()
    if a.scenario=='success':
        assert yielded is not None
        assert caught is None and Path(yielded)==owned[-1] and owned[-1].is_dir()
        generator.close()
    else:assert caught is primary
    remaining=owned[-1].exists()
    assert remaining is (a.expect=='baseline' and a.scenario!='success')
    assert not attempts
    result={'scenario':a.scenario,'expect':a.expect,'primary_identity':caught is primary if caught else None,'selected_directory_remaining_before_rescue':remaining,'allocation_count':len(owned),'requested_directory_arguments':requested,'first_long_directory_removed':not owned[0].exists(),'cleanup_calls':len(removed),'mode_effects':modes,'success_yield_then_close':a.scenario=='success','forbidden_attempts':attempts}
finally:
    generator.close()
    for path in owned:
        if path.exists():shutil.rmtree(path)
    long_root.rmdir()
assert result is not None and not attempts
a.output.write_text(json.dumps(result,indent=2)+'\n')
