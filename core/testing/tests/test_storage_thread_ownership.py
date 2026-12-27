"""Storage race tests retire real writers before their temporary state exits."""

import ast
import builtins
import importlib.util
import threading
import sys
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType

import pytest


_CASES = {
    "witness-same": ("core/witness/tests/test_store.py", None,
                     "test_concurrent_same_hash_writes_do_not_race", 16),
    "witness-distinct": ("core/witness/tests/test_store.py", None,
                         "test_concurrent_distinct_hash_writes_succeed", 8),
    "attempts": ("core/labeled_attempts/test_store.py", None,
                 "test_concurrent_writes_do_not_overwrite", 20),
    "cache": ("core/json/tests/test_cache.py", None,
              "test_concurrent_threads_same_key_no_torn_writes", 8),
    "json": ("core/json/tests/test_utils.py", "TestSaveJson",
             "test_concurrent_threads_same_path_no_torn_writes", 8),
}

# Only the witness writers use a signing key, and their threads use it first.
_CASE_PARAMS = [pytest.param(case, marks=pytest.mark.fresh_process)
                if case.startswith("witness") else case for case in _CASES]


@pytest.mark.parametrize("case", _CASE_PARAMS)
@pytest.mark.parametrize("kind", [RuntimeError, KeyboardInterrupt, SystemExit])
@pytest.mark.parametrize("after", [False, True], ids=["before", "after"])
@pytest.mark.parametrize("position", ["first", "middle", "last"])
def test_started_writers_retire(case, kind, after, position, tmp_path):
    _exercise(case, "start", kind, after, position, tmp_path)


@pytest.mark.parametrize("case", _CASE_PARAMS)
@pytest.mark.parametrize("kind", [RuntimeError, KeyboardInterrupt, SystemExit])
@pytest.mark.parametrize("after", [False, True], ids=["before", "after"])
def test_join_faults_retire_writers(case, kind, after, tmp_path):
    _exercise(case, "join", kind, after, "first", tmp_path)


def _exercise(case, operation, kind, after, position, tmp_path, *, after_barrier=False):
    filename, classname, name, count = _CASES[case]
    source = Path(__file__).resolve().parents[3] / filename
    spec = importlib.util.spec_from_file_location("owned_storage_" + case.replace("-", "_"), source)
    owner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(owner)
    tree = ast.parse(source.read_text())
    body = (next(n for n in tree.body if isinstance(n, ast.ClassDef)
                 and n.name == classname).body if classname else tree.body)
    method = next(n for n in body if isinstance(n, ast.FunctionDef) and n.name == name)
    workers, barriers = [], []
    failure = kind("owned storage-worker fault")
    fired = False
    index = {"first": 0, "middle": 1, "last": count - 1}[position]

    if after_barrier:
        assert case in ("cache", "json", "witness-distinct")
        target_node = next(n for n in ast.walk(method) if isinstance(n, ast.FunctionDef)
                           and n is not method and n.name in ("writer", "worker"))
        loop_line = next(n.lineno for n in ast.walk(target_node) if isinstance(n, ast.For))
        all_waiting, release_workers = threading.Event(), threading.Event()
        arrivals, writes, resumed = [], [], []
        arrival_lock = threading.Lock()
        write = (owner.JsonCache.put if case == "cache" else
                 owner.save_json if case == "json" else owner.WitnessStore.put)
        write_code = write.__code__

    class Worker(threading.Thread):
        def start(self):
            nonlocal fired
            if operation == "start" and workers.index(self) == index and not fired:
                fired = True
                if after:
                    super().start()
                if after_barrier:
                    assert all_waiting.wait(5), "writers never reached their actual post-barrier loops"
                raise failure
            return super().start()

        def run(self):
            if not after_barrier:
                return super().run()
            target = self._target
            held = False
            previous_trace, previous_profile = sys.gettrace(), sys.getprofile()
            assert previous_trace is None and previous_profile is None, "worker hook already owned"
            def trace(frame, event, argument):
                nonlocal held
                if frame.f_code is not target.__code__:
                    return None
                if event == "line" and frame.f_lineno == loop_line and not held:
                    held = True
                    with arrival_lock:
                        arrivals.append(self)
                        if len(arrivals) == count:
                            all_waiting.set()
                    assert release_workers.wait(5), "owned cancellation release did not run"
                    resumed.append(self)
                return trace
            def observe(frame, event, argument):
                if event == "call" and frame.f_code is write_code:
                    writes.append(self)
            try:
                sys.setprofile(observe)
                sys.settrace(trace)
                return super().run()
            finally:
                sys.settrace(previous_trace)
                sys.setprofile(previous_profile)

        def join(self, *args, **kwargs):
            nonlocal fired
            if operation == "join" and workers.index(self) == index and not fired:
                fired = True
                if after:
                    super().join(*args, **kwargs)
                raise failure
            return super().join(*args, **kwargs)

    def thread(*args, **kwargs):
        value = Worker(*args, **kwargs)
        workers.append(value)
        return value

    def barrier(*args, **kwargs):
        value = threading.Barrier(*args, **kwargs)
        barriers.append(value)
        return value

    private = ModuleType("threading")
    vars(private).update(vars(threading))
    private.Thread = thread
    private.Barrier = barrier

    def importing(name, *args, **kwargs):
        if name == "threading":
            return private
        return builtins.__import__(name, *args, **kwargs)

    namespace = dict(vars(owner), __builtins__=dict(vars(builtins), __import__=importing))
    module = ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[]))
    exec(compile(module, str(source), "exec"), namespace)
    if after_barrier:
        original_retiring = namespace["retiring_threads"]
        @contextmanager
        def controlled_retiring(workers, *, release, timeout):
            def release_both():
                try:
                    release()
                finally:
                    release_workers.set()
            with original_retiring(workers, release=release_both, timeout=timeout):
                yield
        namespace["retiring_threads"] = controlled_retiring
    native_owner = getattr(owner, classname) if classname else owner
    original = getattr(native_owner, name)
    arguments = (native_owner(),) if classname else (tmp_path,)
    try:
        with pytest.raises(kind) as caught:
            namespace[name](*arguments)
        assert caught.value is failure
        assert fired
        assert getattr(native_owner, name) is original
        assert threading.Thread is not Worker
        assert not any(worker.is_alive() for worker in workers)
        if after_barrier:
            assert len(arrivals) == count
            assert all(any(value is worker for worker in workers) for value in arrivals)
            assert all_waiting.is_set() and release_workers.is_set()
            assert len(resumed) == count and len({id(worker) for worker in resumed}) == count
            assert all(any(value is worker for worker in workers) for value in resumed)
            assert writes == [], "cancelled workers continued their actual storage writes"
    finally:
        if after_barrier:
            release_workers.set()
        for value in barriers:
            value.abort()
        for worker in workers:
            if worker.ident is not None:
                threading.Thread.join(worker, timeout=2)
        assert not any(worker.is_alive() for worker in workers)


@pytest.mark.parametrize("case", [
    "cache", "json", pytest.param("witness-distinct", marks=pytest.mark.fresh_process)])
def test_cancellation_after_actual_barrier_stops_storage_writer_loops(case, tmp_path):
    _exercise(case, "start", SystemExit, True, "last", tmp_path, after_barrier=True)
