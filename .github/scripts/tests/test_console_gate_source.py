"""Console gate binds its genuine source helper without application bootstrap."""

import builtins
import importlib.util
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree


SCRIPT = Path(__file__).resolve().parents[1] / "check_console_chokepoint.py"
AUDIT = SCRIPT.parents[2] / "core/logging/console_audit.py"


@pytest.mark.parametrize("mode", [
    "offence", "clean", "default-root", "git-error", "os-error",
    "interrupt", "exit", "load-error", "load-interrupt", "load-exit",
])
def test_console_gate_preserves_import_state_and_uses_installed_helper(tmp_path, capsys, mode):
    target = tmp_path / "owned-target"
    (target / "core/logging").mkdir(parents=True)
    # These are source inputs, never executed: the original package import is
    # bridged to the genuine installed function to keep this control inert.
    for path in ("core/__init__.py", "core/logging/__init__.py", "core/logging/console_audit.py"):
        (target / path).write_text('raise AssertionError("audited package must not execute")\n')
    (target / "core/owned.py").write_text(
        'import logging\nlogging.basicConfig()\n' if mode == "offence" else 'VALUE = 1\n')
    target = target.resolve()
    root = SCRIPT.parents[2] if mode == "default-root" else target
    failure = {
        "git-error": subprocess.CalledProcessError(128, ["git"]),
        "os-error": OSError("owned metadata read refusal"),
        "interrupt": KeyboardInterrupt("owned metadata stop"),
        "exit": SystemExit(31),
        "load-error": ImportError("owned source-load refusal"),
        "load-interrupt": KeyboardInterrupt("owned source-load stop"),
        "load-exit": SystemExit(32),
    }.get(mode)
    commands, loads, package_imports, origins = [], [], [], []

    def git_transport(command, **kwargs):
        commands.append(command)
        assert command[:5] == ["git", "-C", str(root), "ls-files", "-z"]
        assert "core" in command[5:]
        assert kwargs["capture_output"] is True and kwargs["check"] is True
        if failure is not None and not mode.startswith("load-"):
            raise failure
        raw = b"" if mode == "default-root" else b"core/owned.py\0"
        return subprocess.CompletedProcess(command, 0, stdout=raw, stderr=b"")

    def genuine_namespace():
        with fresh_module_tree("console_audit"):
            with patch.object(sys, "path", [str(AUDIT.parent), *sys.path]):
                installed = importlib.import_module("console_audit")
            if installed.__file__ is None or Path(installed.__file__).resolve() != AUDIT.resolve():
                raise ImportError("Console detector belongs to a different source tree")
            if (installed.__spec__ is None or installed.__spec__.origin is None
                    or Path(installed.__spec__.origin).resolve() != AUDIT.resolve()):
                raise ImportError("Console detector has a foreign import origin")
            namespace = vars(installed)
        function = namespace["_runtime_console_offences"]
        assert Path(function.__code__.co_filename).resolve() == AUDIT
        assert function.__globals__["_candidates"].__globals__ is function.__globals__
        # Only the fresh helper's Git transport changes; all detector/walker
        # functions remain the actual installed implementation.
        function.__globals__["subprocess"] = SimpleNamespace(run=git_transport)
        origins.append(Path(function.__code__.co_filename).resolve())
        return namespace

    genuine = genuine_namespace()
    original_import = builtins.__import__

    def owned_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "core.logging.console_audit":
            package_imports.append((name, sys.path[0]))
            if mode.startswith("load-"):
                raise failure
            return SimpleNamespace(_runtime_console_offences=genuine["_runtime_console_offences"])
        if name == "core" or name.startswith("core."):
            raise AssertionError("application package imports are outside this source-only control")
        return original_import(name, globals, locals, fromlist, level)

    def installed_source(path):
        loads.append(path)
        assert Path(path) == AUDIT
        if mode.startswith("load-"):
            raise failure
        return genuine_namespace()

    spec = importlib.util.spec_from_file_location("owned_console_gate", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    module.__dict__["__builtins__"] = dict(vars(builtins), __import__=owned_import)
    spec.loader.exec_module(module)
    assert Path(module.main.__code__.co_filename).resolve() == SCRIPT
    # A private transport facade observes/delegates runpy; stdlib state stays
    # untouched. The unused attribute keeps the original-source control inert.
    module.runpy = SimpleNamespace(run_path=installed_source)
    with patch.object(sys, "path", sys.path.copy()):
        caller = sys.path
        contents = caller.copy()
        argv, argv_contents = sys.argv, sys.argv.copy()
        args = [] if mode == "default-root" else ["--root", str(target)]
        if failure is None:
            assert module.main(args) == (1 if mode == "offence" else 0)
            output = capsys.readouterr().out
            assert ("core/owned.py:2" in output) is (mode == "offence")
            assert ("no offences" in output) is (mode != "offence")
        else:
            with pytest.raises(type(failure)) as caught:
                module.main(args)
            assert caught.value is failure
        assert sys.path is caller and sys.path == contents
        assert sys.argv is argv and sys.argv == argv_contents
    assert package_imports == []
    assert loads == [str(AUDIT)]
    assert all(path == AUDIT for path in origins)
    assert bool(commands) is (not mode.startswith("load-"))
