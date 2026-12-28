"""Verify the workflow gate bootstrap commands and installed console checker."""

from __future__ import annotations

import builtins
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

_SCRIPT = Path(__file__).resolve().parents[1] / "check_workflow_pipefail.py"
REPO_ROOT = Path(__file__).resolve().parents[3]
_YAML_HELPER = Path(__file__).resolve().parents[1] / "ci_workflow_yaml.py"


def _check_reader_origin(source: ModuleType) -> None:
    if source.__file__ is None or Path(source.__file__).resolve() != _YAML_HELPER.resolve():
        raise ImportError("Workflow reader belongs to a different source tree")
    if (source.__spec__ is None or source.__spec__.origin is None
            or Path(source.__spec__.origin).resolve() != _YAML_HELPER.resolve()):
        raise ImportError("Workflow reader has a foreign import origin")


@pytest.mark.parametrize('workflow,job,python_id', [
    ('lint.yml', 'repo-invariants', 'invariant_python'),
    ('miswiring-scan.yml', 'repository-contracts', 'python'),
])
@pytest.mark.parametrize('state', ['success', 'missing-pin', 'pip-failure'])
def test_actual_pipeline_yaml_bootstrap_uses_project_pin_and_preserves_failure(
    tmp_path, workflow, job, python_id, state,
):
    import os
    import shlex
    import shutil
    import subprocess
    import sys

    with fresh_module_tree("ci_workflow_yaml"):
        with patch.object(sys, "path", [str(_YAML_HELPER.parent), *sys.path]):
            import ci_workflow_yaml as reader
        _check_reader_origin(reader)
    pipeline = reader.load_mapping((REPO_ROOT / '.github/workflows' / workflow).read_text())
    steps = pipeline['jobs'][job]['steps']
    installs = [step for step in steps if step.get('id') == 'pipeline_yaml']
    assert len(installs) == 1
    install = installs[0]
    gates = [step for step in steps if 'python3 .github/scripts/check_workflow_pipefail.py' in step.get('run', '')]
    assert len(gates) == 1
    for step in (install, gates[0]):
        assert '!cancelled()' in step['if']
        assert "steps." + python_id + ".outcome == 'success'" in step['if']
        assert 'continue-on-error' not in step
    assert "steps.pipeline_yaml.outcome == 'success'" in gates[0]['if']
    assert steps.index(install) < steps.index(gates[0])
    repo = tmp_path / 'repo'
    scripts = repo / '.github/scripts'
    scripts.mkdir(parents=True)
    selector = _SCRIPT.with_name('ci_tool_requirement.py')
    (scripts / selector.name).write_bytes(selector.read_bytes())
    deps = [] if state == 'missing-pin' else ['pyyaml==7.8.9']
    (repo / 'pyproject.toml').write_text('[project]\ndependencies = ' + json.dumps(deps) + '\n')
    tools = tmp_path / 'tools'
    tools.mkdir()
    python3 = tools / 'python3'
    python3.write_text('#!/bin/sh\nexec ' + shlex.quote(sys.executable) + ' "$@"\n')
    python3.chmod(0o700)
    log = tmp_path / 'pip.json'
    pip = tools / 'pip'
    pip.write_text(f'#!{sys.executable} -IB\n' +
                   'import json,os,sys\nfrom pathlib import Path\n' +
                   'Path(os.environ["OWNED_PIP"]).write_text(json.dumps(sys.argv[1:]))\n' +
                   'sys.exit(29 if os.environ["OWNED_PIP_FAILURE"] == "1" else 0)\n')
    pip.chmod(0o700)
    bash = shutil.which('bash')
    assert bash is not None, 'bash is required to exercise the workflow shell'
    result = subprocess.run(
        [bash, '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', install['run']],
        cwd=repo, env=dict(os.environ, PATH=str(tools) + os.pathsep + os.defpath,
                           OWNED_PIP=str(log), OWNED_PIP_FAILURE=str(int(state == 'pip-failure'))),
        capture_output=True, text=True, timeout=5,
    )
    if state == 'missing-pin':
        assert result.returncode != 0
        assert not log.exists(), result.stdout + result.stderr
    else:
        assert result.returncode == (29 if state == 'pip-failure' else 0), result.stdout + result.stderr
        assert json.loads(log.read_text()) == ['install', 'pyyaml==7.8.9']


with fresh_module_tree("ci_workflow_yaml"):
    with patch.object(sys, "path", [str(_YAML_HELPER.parent), *sys.path]):
        import ci_workflow_yaml as source
    _check_reader_origin(source)


@pytest.mark.parametrize('missing', [None, 'pytest', 'pyyaml'])
def test_ci_bootstrap_resolves_both_existing_pins_before_install(tmp_path, missing):
    import json
    import os
    import subprocess
    import sys

    workflow_root = Path(__file__).resolve().parents[3]
    ci_document = source.load_mapping((workflow_root / '.github/workflows/tests.yml').read_text())
    owners = [step for step in ci_document['jobs']['ci-lint-tests']['steps']
              if step.get('id') == 'ci_test_deps']
    assert len(owners) == 1
    command = owners[0]['run']
    script = tmp_path / '.github/scripts/ci_tool_requirement.py'
    script.parent.mkdir(parents=True)
    script.write_bytes((workflow_root / '.github/scripts/ci_tool_requirement.py').read_bytes())
    pytest_pin = [] if missing == 'pytest' else ['pytest==9.1.1']
    yaml_pin = [] if missing == 'pyyaml' else ['pyyaml==6.0.3']
    (tmp_path / 'pyproject.toml').write_text(
        '[project]\ndependencies = ' + json.dumps(yaml_pin) +
        '\n[dependency-groups]\ntest = ' + json.dumps(pytest_pin + ['pytest-xdist==3.8.0']) + '\nlint = [\"ruff==0.14.0\"]\n')
    tools = tmp_path / 'bin'
    tools.mkdir()
    (tools / 'python3').symlink_to(sys.executable)
    pip = tools / 'pip'
    pip.write_text('#!' + sys.executable + '\nimport json,pathlib,sys\n'
                   'p=pathlib.Path("pip-args.json")\n'
                   'calls=json.loads(p.read_text()) if p.exists() else []\n'
                   'p.write_text(json.dumps(calls + [sys.argv[1:]]))\n')
    pip.chmod(0o700)
    result = subprocess.run(['bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', command],
                            cwd=tmp_path, env=dict(os.environ, PATH=str(tools) + os.pathsep + os.defpath),
                            capture_output=True, text=True, timeout=10)
    if missing:
        assert result.returncode != 0
        assert not (tmp_path / 'pip-args.json').exists()
    else:
        assert result.returncode == 0, result.stderr
        calls = json.loads((tmp_path / 'pip-args.json').read_text())
        assert calls[0] == ['install', 'pytest==9.1.1', 'pyyaml==6.0.3']
        assert calls[1:] == [['install', 'pytest-xdist==3.8.0', 'ruff==0.14.0']]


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
