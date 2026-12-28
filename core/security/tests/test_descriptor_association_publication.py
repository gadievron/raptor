"""Cold registry publication retains the original lexical association."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from core.testing.processes import run_in_process_group
from core.testing.standalone_cli import standalone_cli_env


_WORKER = r'''
import importlib
import importlib.abc
import importlib.machinery
import json
from pathlib import Path
import sys
import threading
from types import ModuleType

root, mode = Path(sys.argv[1]), sys.argv[2]
sys.path.insert(0, str(root))
from core.security import mac_key as mac
name = 'core.security._journal_child_descriptors'
assert name not in sys.modules
assert Path(mac.__file__).resolve() == root/'core/security/mac_key.py'

if mode == 'cold':
    published, release = threading.Event(), threading.Event()
    failures = []

    class GateLoader:
        def __init__(self, original):
            self.original = original

        def create_module(self, spec):
            return self.original.create_module(spec)

        def exec_module(self, module):
            assert sys.modules[name] is module
            published.set()
            assert release.wait(5), 'original import was not released'
            self.original.exec_module(module)

    class GateFinder:
        def find_spec(self, fullname, path, target=None):
            if fullname != name:
                return None
            spec = importlib.machinery.PathFinder.find_spec(fullname, path)
            assert spec is not None and spec.loader is not None
            spec.loader = GateLoader(spec.loader)
            return spec

    finder = GateFinder()
    sys.meta_path.insert(0, finder)

    def load_original():
        try:
            importlib.import_module(name)
        except BaseException as error:
            failures.append(error)

    thread = threading.Thread(target=load_original)
    thread.start()
    try:
        assert published.wait(5), 'original module was not published'
        assert not hasattr(sys.modules[name], 'active_scope')
        # A partial module is real, but its original association is already
        # defined. This must neither dereference a missing getter nor wait.
        mac._require_explicit_original_descriptor_scope(None)
    finally:
        release.set()
        thread.join(5)
        sys.meta_path.remove(finder)
    assert not thread.is_alive() and not failures, failures
else:
    importlib.import_module(name)

registry = sys.modules[name]
assert registry._CURRENT is mac._ORIGINAL_DESCRIPTOR_CURRENT
assert mac._ORIGINAL_DESCRIPTOR_MODULE is registry
assert mac._ORIGINAL_DESCRIPTOR_GETTER is registry.active_scope
assert registry.active_scope() is None

def refused(operation, message):
    try:
        operation()
    except mac.ExistingKeyRefused as error:
        assert message in str(error)
    else:
        raise AssertionError('original association refusal was lost')

if mode == 'active':
    scope = registry.DescriptorScope().enter()
    try:
        assert mac._ORIGINAL_DESCRIPTOR_CURRENT.get() is scope
        refused(lambda: mac._require_explicit_original_descriptor_scope(None),
                'explicit key FD participation')
        refused(lambda: mac._require_explicit_original_descriptor_scope(object()),
                'explicit key FD participation')
        mac._require_explicit_original_descriptor_scope(scope)
    finally:
        assert scope.retire() == []
    assert registry.active_scope() is None
elif mode == 'alias':
    original = registry._CURRENT
    try:
        registry._CURRENT = object()
        refused(lambda: mac._require_explicit_original_descriptor_scope(None),
                'association changed')
        del registry._CURRENT
        refused(lambda: mac._require_explicit_original_descriptor_scope(None),
                'association is missing')
    finally:
        registry._CURRENT = original
elif mode == 'getter':
    original = registry.active_scope
    try:
        registry.active_scope = lambda: None
        refused(lambda: mac._require_explicit_original_descriptor_scope(None),
                'getter changed')
        del registry.active_scope
        refused(lambda: mac._require_explicit_original_descriptor_scope(None),
                'getter changed')
    finally:
        registry.active_scope = original
elif mode == 'module':
    try:
        sys.modules[name] = ModuleType(name)
        refused(lambda: mac._require_explicit_original_descriptor_scope(None),
                'registry publication changed')
        del sys.modules[name]
        refused(lambda: mac._require_explicit_original_descriptor_scope(None),
                'registry publication changed')
    finally:
        sys.modules[name] = registry
elif mode == 'republication':
    original_association = registry._CURRENT
    original_getter = registry.active_scope
    original_active = registry._ACTIVE
    refused(lambda: importlib.reload(registry), 'already published')
    assert registry._CURRENT is original_association
    assert registry.active_scope is original_getter
    assert registry._ACTIVE is original_active
else:
    assert mode == 'cold'

mac._require_explicit_original_descriptor_scope(None)
assert registry._CURRENT is mac._ORIGINAL_DESCRIPTOR_CURRENT
assert not mac._NORMAL_DENIAL_FAILURE
assert not mac._NORMAL_DENIAL_RECORDS
print(json.dumps({'mode': mode, 'ok': True}))
'''


@pytest.mark.parametrize('mode', [
    'cold', 'alias', 'getter', 'module', 'republication',
    # macOS opens no descriptor scope: test_key_custody_on_macos.py
    pytest.param('active', marks=pytest.mark.linux_native)])
def test_original_descriptor_association_publication(mode):
    root = Path(__file__).resolve().parents[3]
    with standalone_cli_env() as env:
        completed = run_in_process_group(
            [sys.executable, '-B', '-S', '-c', _WORKER, str(root), mode],
            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=20,
        )
    assert completed.returncode == 0, completed.stderr.decode('utf-8', 'replace')
    assert json.loads(completed.stdout) == {'mode': mode, 'ok': True}
