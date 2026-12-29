import argparse
from collections.abc import Callable
import ast
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

parser = argparse.ArgumentParser()
parser.add_argument("root", type=Path)
parser.add_argument("site", choices=("demotion", "landlock"))
parser.add_argument("scenario", choices=("second-error", "second-interrupt", "healthy"))
parser.add_argument("output", type=Path)
args = parser.parse_args()
attempts: list[str] = []
def audit(event, values):
    if event.startswith(("subprocess.", "socket.", "ctypes.dlopen", "ctypes.dlsym")) or event in {"os.system", "os.fork", "os.forkpty", "os.posix_spawn", "os.exec", "pty.spawn"}:
        attempts.append(event)
        raise PermissionError("denied suffix proof boundary: " + event)
sys.addaudithook(audit)
path, class_name, digest = {
    "demotion": ("core/sandbox/tests/test_backend_demotion.py", "_Base", "0bb209669325aab5b74f27fff86b207d38fc6926bc34630ff371e4679b085454"),
    "landlock": ("core/sandbox/tests/test_ll_private_scratch.py", "TestRestrictedLandlockOnlyScratch", "70a52c26eb0f505e460100cfd4483adf5405f11007eb522de17f37d22734ae87"),
}[args.site]
source_path = args.root / path
source = source_path.read_bytes()
assert hashlib.sha256(source).hexdigest() == digest
module = ast.parse(source)
cls = next(n for n in module.body if isinstance(n, ast.ClassDef) and n.name == class_name)
method = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == "setUp")
assert not method.decorator_list
start = next(i for i, n in enumerate(method.body) if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Attribute) and n.value.func.attr == "TemporaryDirectory")
method.body = method.body[start:]
assert len(method.body) == 6
# Keep the six allocation and cleanup statements independently reviewable.
expected_suffix = {
    "_Base": '''
self._tgt = tempfile.TemporaryDirectory(prefix="raptor-dem-t-")
self.addCleanup(self._tgt.cleanup)
self._out = tempfile.TemporaryDirectory(prefix="raptor-dem-o-")
self.addCleanup(self._out.cleanup)
self.tgt = os.path.realpath(self._tgt.name)
self.out = os.path.realpath(self._out.name)
''',
    "TestRestrictedLandlockOnlyScratch": '''
self._target = tempfile.TemporaryDirectory(prefix="raptor-tgt-")
self.addCleanup(self._target.cleanup)
self._out = tempfile.TemporaryDirectory(prefix="raptor-out-")
self.addCleanup(self._out.cleanup)
self.target = os.path.realpath(self._target.name)
self.out = os.path.realpath(self._out.name)
''',
}
selected = ast.Module(body=method.body, type_ignores=[])
expected = ast.parse(expected_suffix[class_name])
assert ast.dump(selected, include_attributes=False) == ast.dump(expected, include_attributes=False)
assert {n.id for n in ast.walk(method) if isinstance(n, ast.Name)} <= {"self", "tempfile", "os"}
case = unittest.TestCase()
allocated: list[tempfile.TemporaryDirectory[str]] = []
calls: list[int] = []
primary = KeyboardInterrupt("owned second allocation refusal") if args.scenario == "second-interrupt" else OSError("owned second allocation refusal")
def allocate(*positional, **keywords):
    calls.append(len(calls) + 1)
    assert len(calls) <= 2
    if len(calls) == 2 and args.scenario != "healthy":
        raise primary
    directory = tempfile.TemporaryDirectory(*positional, **keywords)
    allocated.append(directory)
    return directory
namespace: dict[str, object] = {"tempfile": SimpleNamespace(TemporaryDirectory=allocate), "os": SimpleNamespace(path=SimpleNamespace(realpath=os.path.realpath))}
exec(compile(ast.Module(body=[method], type_ignores=[]), str(source_path), "exec"), namespace)
caught = None
result = None
try:
    try:
        setup = namespace["setUp"]
        assert callable(setup)
        setup(case)
    except BaseException as error:
        caught = error
    assert calls == [1, 2]
    assert caught is (None if args.scenario == "healthy" else primary)
    assert len(allocated) == (2 if args.scenario == "healthy" else 1)
    # unittest returns the outcome for compatibility, although its stub says None.
    run_cleanups: Callable[[], object] = case.doCleanups
    assert run_cleanups()
    remaining = [Path(directory.name).exists() for directory in allocated]
    assert remaining == ([False, False] if args.scenario == "healthy" else [False])
    result = {"site": args.site, "scenario": args.scenario, "scope": "selected allocation suffix only", "primary_identity": caught is primary if caught is not None else None, "remaining_before_rescue": remaining, "forbidden_attempts": attempts}
finally:
    for directory in allocated:
        directory.cleanup()
assert not attempts, attempts
assert result is not None
args.output.write_text(json.dumps(result, indent=2) + "\n")
