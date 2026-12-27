"""A launch in one thread waits for another thread's unfinished import.

Each case runs in a fresh interpreter, because the module must not be loaded.
"""

import os
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest

REPO = Path(__file__).resolve().parents[3]

_SLOW_IMPORT = '''
import importlib.util, sys, threading

class SlowLoader:
    """Hold one module half imported: published, but with no attributes yet."""
    def __init__(self, name, fail):
        self.name, self.fail = name, fail
        self.published, self.release = threading.Event(), threading.Event()
    def find_spec(self, name, path=None, target=None):
        if name != self.name:
            return None
        sys.meta_path.remove(self)
        spec = importlib.util.find_spec(name)
        original = spec.loader.exec_module
        def exec_module(module):
            self.published.set()
            assert self.release.wait(20)
            if self.fail:
                raise ImportError("synthetic import failure")
            original(module)
        spec.loader.exec_module = exec_module
        return spec

def begin(name, fail=False):
    slow = SlowLoader(name, fail)
    sys.meta_path.insert(0, slow)
    def load():
        try:
            __import__(name)
        except ImportError:
            pass
    thread = threading.Thread(target=load)
    thread.start()
    assert slow.published.wait(20) and name in sys.modules
    threading.Timer(0.3, slow.release.set).start()
    return thread
'''


def _fresh(body, tmp_path):
    env = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1",
           "RAPTOR_CONFIG": str(tmp_path / "absent" / "models.json")}
    done = subprocess.run([sys.executable, "-c", _SLOW_IMPORT + textwrap.dedent(body)],
                          env=env, stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr[-3000:]
    return done.stdout.strip()


@pytest.mark.parametrize("name", [
    "core.startup._journal_initial_origin", "core.coverage.journal_mac"])
def test_launch_check_waits_for_another_threads_import(tmp_path, name):
    assert _fresh(f'''
        from core.security._journal_execution_policy import (
            refuse_unsupported_original_journal_execution as check)
        thread = begin({name!r})
        check()
        thread.join()
        print("admitted")
    ''', tmp_path) == "admitted"


@pytest.mark.parametrize("retry_works", [False, True])
def test_failed_import_in_another_thread_still_refuses(tmp_path, retry_works):
    # Nothing establishes that no owner exists, even if a retry succeeds.
    assert _fresh(f'''
        from core.security._journal_execution_policy import (
            refuse_unsupported_original_journal_execution as check)
        from core.security._journal_refusal import JournalProtectionRefused
        name = "core.startup._journal_initial_origin"
        class Broken:
            def find_spec(self, wanted, path=None, target=None):
                if wanted == name:
                    raise ImportError("synthetic import failure")
        thread = begin(name, fail=True)
        if not {retry_works}:
            sys.meta_path.insert(0, Broken())
        try:
            check()
        except JournalProtectionRefused:
            print("refused")
        thread.join()
    ''', tmp_path) == "refused"


def test_module_nobody_imported_stays_unimported(tmp_path):
    assert _fresh('''
        from core.security._journal_execution_policy import (
            refuse_unsupported_original_journal_execution as check)
        check()
        assert "core.startup._journal_initial_origin" not in sys.modules
        assert "core.coverage.journal_mac" not in sys.modules
        print("untouched")
    ''', tmp_path) == "untouched"
