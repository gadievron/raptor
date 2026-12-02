"""Readiness failures retire children before startup ownership is returned."""

import contextlib
import importlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from core.testing.module_bindings import patch_module_attribute
from core.testing.module_views import module_function_view, scoped_function_imports

_HELPERS = ("holder", "audit", "lifecycle", "wrapper")
_MODULES = {
    "holder": "core.atomic_fs.tests.test_fs_lock_bounded",
    "audit": "core.audit.tests.test_run_lock",
    "lifecycle": "core.run.tests.test_lifecycle_hook",
    "wrapper": "packages.joern.tests.test_runner",
    "checkpoint": "core.coverage.tests.test_journal_checkpoint_killmatrix",
}
_CASES = [
    (helper, fault)
    for helper in _HELPERS
    for fault in ("io", "interrupt", "invalid", "none")
]
_CASES += [("wrapper", "identity"), ("holder", "timeout")]
_CASES += [("checkpoint", fault) for fault in ("clock", "interrupt", "wait", "none")]


def _proc_fields(pid):
    stat = Path(f"/proc/{pid}/stat")
    if stat.exists():
        return stat.read_text().rsplit(")", 1)[1].split()
    return None


def _alive(pid, starttime=None):
    try:
        fields = _proc_fields(pid)
        if fields is not None:
            return fields[0] != "Z" and (
                starttime is None or fields[19] == starttime
            )
        if starttime is not None:
            return False
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, FileNotFoundError):
        return False


def _in_group(pid, group, starttime=None):
    try:
        return _alive(pid, starttime) and os.getpgid(pid) == group
    except ProcessLookupError:
        return False


def test_descendant_liveness_tracks_the_recorded_incarnation(monkeypatch):
    fields = ["S"] + ["0"] * 18 + ["old-start"]
    monkeypatch.setattr(sys.modules[__name__], "_proc_fields", lambda pid: fields)
    assert _alive(123, "old-start"), "live original descendant must remain visible"
    fields[19] = "new-start"
    assert not _alive(123, "old-start"), "a recycled PID is not an owned survivor"
    assert _alive(123, "new-start"), "the replacement process is itself alive"
    fields[0] = "Z"
    assert not _alive(123, "new-start"), "a killed zombie is no longer running"


@pytest.mark.skipif(os.name != "posix", reason="POSIX owned child fixtures")
@pytest.mark.parametrize("helper,fault", _CASES)
def test_readiness_setup_owns_child_until_return(helper, fault, tmp_path, monkeypatch):
    module = importlib.import_module(_MODULES[helper])
    started = []
    owned = contextlib.ExitStack()
    descendants = []
    real_popen = subprocess.Popen
    ready = tmp_path / "owned-startup"
    code = "import pathlib,subprocess,sys,time\n"
    if helper == "wrapper":
        code += "p=subprocess.Popen([sys.executable,'-I','-c','import time; time.sleep(60)'])\npid=p.pid\nline=str(pid)\n"
    else:
        code += "pid=0\n"
        code += (
            "line="
            + repr(
                {
                    "holder": "held",
                    "audit": "READY",
                    "lifecycle": "ready",
                    "checkpoint": "unused",
                }[helper]
            )
            + "\n"
        )
    code += f"ready=pathlib.Path({str(ready)!r})\npending=ready.with_suffix('.pending')\npending.write_text(str(pid))\npending.replace(ready)\n"
    if helper == "checkpoint" and fault == "none":
        code += f"pathlib.Path({str(tmp_path / 'ready-controlled')!r}).touch()\n"
    code += "print(line,flush=True)\ntime.sleep(60)\n"

    def failure(*args, **kwargs):
        if fault == "interrupt":
            raise KeyboardInterrupt("owned readiness interruption")
        if fault == "identity":
            raise RuntimeError("owned readiness identity failure")
        raise OSError("owned readiness failure")

    class StartupStream:
        def __init__(self, stream):
            self.stream = stream

        def __getattr__(self, name):
            return getattr(self.stream, name)

        def readline(self, *args, **kwargs):
            if fault in ("io", "interrupt"):
                return failure()
            if fault == "invalid":
                return "not-ready\n"
            return self.stream.readline(*args, **kwargs)

    def popen(command, **options):
        process = real_popen(
            [sys.executable, "-I", "-c", code],
            **(options | {"start_new_session": True}),
        )
        started.append(process)
        deadline = time.monotonic() + 5
        while not ready.exists():
            assert time.monotonic() < deadline, "owned fixture did not initialize"
            time.sleep(0.01)
        pid = int(ready.read_text())
        if pid:
            fields = _proc_fields(pid)
            # Anchor before readiness injection can kill the child. Match the
            # native wrapper proof: a reused PID is a different incarnation.
            descendants.append((pid, fields[19] if fields is not None else None))
        if helper != "checkpoint":
            process.stdout = StartupStream(process.stdout)
        return process

    wrapper_view = None

    def invoke():
        if helper == "holder":
            return owned.enter_context(module._spawn_holder(tmp_path / "lock", tmp_path))
        if helper == "audit":
            return module._spawn("owned stub")
        if helper == "lifecycle":
            return getattr(
                module, "TestSessionEndLivenessProof"
            )._spawn_claude_shaped_stub(tmp_path)
        if helper == "wrapper":
            return wrapper_view._owned_wrapper(
                module.TestStallKillAddressesTheGroup()
            )
        return module._kill_at("controlled", tmp_path / "out", tmp_path)

    try:
        with monkeypatch.context() as patcher:
            if helper == "wrapper":
                wrapper_view = module_function_view(
                    module,
                    bindings={
                        "_owned_wrapper": module.TestStallKillAddressesTheGroup._wrapper_with_grandchild,
                    },
                )
                imports = owned.enter_context(scoped_function_imports(
                    wrapper_view, ("_owned_wrapper",), {"subprocess": subprocess}
                ))
                patch_module_attribute(patcher, imports, "subprocess", "Popen", popen)
            else:
                patch_module_attribute(patcher, module, "subprocess", "Popen", popen)
            if helper == "holder":
                real_read = os.read

                def readiness_read(fd, size):
                    if fault in ("io", "interrupt"):
                        return failure()
                    if fault == "invalid":
                        return b"not-ready\n"
                    return real_read(fd, size)

                patcher.setattr(module, "os", SimpleNamespace(**(vars(os) | {"read": readiness_read})))
                if fault == "timeout":
                    class NoReadiness:
                        def __enter__(self): return self
                        def __exit__(self, *args): return False
                        def register(self, *args): pass
                        def select(self, **kwargs): return []

                    patcher.setattr(module, "selectors", SimpleNamespace(**(vars(module.selectors) | {"DefaultSelector": NoReadiness})))
            if helper == "checkpoint":
                overrides = {}
                if fault in ("clock", "interrupt"):
                    overrides["monotonic"] = failure
                elif fault == "wait":
                    overrides["sleep"] = failure
                patcher.setattr(
                    module, "time", SimpleNamespace(**(vars(time) | overrides))
                )
            if fault == "identity":
                from packages.joern import server

                patcher.setattr(server, "_proc_starttime", failure)
            if fault == "none":
                result = invoke()
            else:
                error = (
                    KeyboardInterrupt
                    if fault == "interrupt"
                    else (ValueError, AssertionError)
                    if fault in ("invalid", "timeout")
                    else RuntimeError
                    if fault == "identity"
                    else OSError
                )
                with pytest.raises(error):
                    invoke()
        assert len(started) == 1
        process = started[0]
        if fault == "none" and helper != "checkpoint":
            assert process.poll() is None, "successful startup lost the owned child"
            returned = result[0] if helper == "wrapper" else result
            assert returned is process
        else:
            assert process.returncode is not None, (
                "failed startup did not reap its child"
            )
            assert all(
                stream is None or stream.closed
                for stream in (
                    process.stdin,
                    process.stdout,
                    process.stderr,
                )
            ), "startup left captured pipes open"
            deadline = time.monotonic() + 2
            while (
                any(_alive(pid, anchor) for pid, anchor in descendants) and time.monotonic() < deadline
            ):
                time.sleep(0.01)
            assert not any(_alive(pid, anchor) for pid, anchor in descendants), (
                "failed startup left a descendant alive"
            )
    finally:
        try:
            owned.close()
        finally:
            for process in started:
                if process.poll() is None or any(
                    _in_group(pid, process.pid, anchor) for pid, anchor in descendants
                ):
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None:
                        stream.close()
