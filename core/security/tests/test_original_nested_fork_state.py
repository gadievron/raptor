"""Original callback state in fresh owned interpreters; no actual fork proof."""

import os
from pathlib import Path
import sys

import pytest

from core.testing.standalone_cli import run_standalone_cli

pytestmark = pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py


_SCRIPT = r'''
import os
from pathlib import Path
import sys
from core.security import _journal_child_descriptors as d

root, filename, scenario = sys.argv[1:]
assert Path(d.__file__).resolve() == Path(root) / "core/security/_journal_child_descriptors.py"
scope = d.DescriptorScope().enter()
token = None
if scenario == "active":
    token = scope.open(filename, os.O_RDONLY)
else:
    assert scope.retire() == []

class Stopped(BaseException):
    pass

exits = []
def stop(code):
    exits.append(code)
    raise Stopped(code)

# Exercise actual original hook functions in this disposable interpreter.
# No os.fork is invoked and no real parent callback state is reset.
d._before_fork()
d._after_child(_exit=stop)
assert d._FORK_CHILD and not d._ACTIVE and d._CURRENT.get() is None
if token is not None:
    assert token.state == "closed"

lock_calls = []
class CopiedParentLock:
    def acquire(self):
        lock_calls.append("acquire")
        raise AssertionError("copied parent lock touched")
    def release(self):
        lock_calls.append("release")
        raise AssertionError("copied parent lock touched")
d._INSTALL_LOCK = CopiedParentLock()

unsafe = scenario not in {"retired", "active"}
if scenario == "uncertain":
    d._UNCERTAIN = True
elif scenario == "unexpected-active":
    d._ACTIVE.add(object())
elif scenario == "context":
    d._CURRENT.set(object())
elif scenario == "mutation":
    d._MUTATION_DEPTH = 1

d._before_fork()
if scenario == "recursive":
    d._before_fork()
if unsafe:
    try:
        d._after_child(_exit=stop)
    except Stopped:
        pass
    else:
        raise AssertionError("uncertain nested state continued")
    assert exits == [126]
else:
    d._after_child(_exit=stop)
    # Both subsequent parent and child branches must avoid the copied lock.
    d._before_fork()
    d._after_parent()
    d._before_fork()
    d._after_child(_exit=stop)
    assert exits == []
    assert d._FORK_CHILD and not d._ACTIVE and d._CURRENT.get() is None
    try:
        d.DescriptorScope().enter()
    except d.DescriptorCustodyRefused:
        pass
    else:
        raise AssertionError("child reopened original parent custody")
assert lock_calls == []
print("original-nested-callback-state-ok")
'''


@pytest.mark.parametrize("scenario", [
    "retired", "active", "uncertain", "unexpected-active", "context", "mutation", "recursive",
])
def test_original_nested_callback_state(tmp_path, scenario):
    root = Path(__file__).resolve().parents[3]
    path = tmp_path / "ordinary-data"
    path.write_bytes(b"not a key")
    stdout, stderr = tmp_path / "stdout", tmp_path / "stderr"
    with stdout.open("wb") as out, stderr.open("wb") as err:
        result = run_standalone_cli(
            [sys.executable, "-B", "-S", "-c", _SCRIPT, str(root), str(path), scenario],
            cwd=root, env={**os.environ, "PYTHONPATH": str(root)},
            stdout=out, stderr=err, timeout=3,
        )
    with stdout.open("rb") as stream:
        output = stream.read(8193)
    with stderr.open("rb") as stream:
        error = stream.read(8193)
    assert len(output) <= 8192 and len(error) <= 8192
    assert result.returncode == 0, (output, error)
    assert output == b"original-nested-callback-state-ok\n"
