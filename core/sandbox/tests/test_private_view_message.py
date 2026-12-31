"""A host that cannot protect the keys says so before a run starts working."""

import contextlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

import pytest

from core.sandbox import _private_view
from core.testing.stand_in_account import stand_in_interpreter

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox backends")

_ROOT = Path(__file__).resolve().parents[3]
_THIS_PROCESS = """
from core.sandbox import context
context.check_net_available = context.check_mount_available = lambda: False
"""
#: As in Podman, whose own read-only /sys keeps the kernel from mounting a new one.
_NO_SYSFS = """
from core.sandbox import mount_ns
_mount = mount_ns._mount
def _mount_without(source, *a, **k):
    if source == "sysfs":
        raise PermissionError(1, "Operation not permitted")
    return _mount(source, *a, **k)
mount_ns._mount = _mount_without
"""
#: Also for the process that tries a command before the run does.
_TRIAL_TOO = """
import subprocess as _subprocess
_run = _subprocess.run
def _run_without(command, *a, **k):
    if command[1:3] == ["-m", "core.sandbox._private_view"]:
        command = [command[0], "-c", BEFORE + "import sys\\nfrom core.sandbox import _private_view\\n"
                   "sys.exit(_private_view._answer(sys.argv[1]))", *command[3:]]
    return _run(command, *a, **k)
_subprocess.run = _run_without
"""


def _host(limits):
    """Code that gives a process and the trial that it starts the same *limits*."""
    return limits + _TRIAL_TOO.replace("BEFORE", repr(limits))


_NO_NAMESPACES = _host(_THIS_PROCESS)
_WORKER = """
import json, subprocess, sys
from core.sandbox import context
from core.sandbox._private_view import require_private_view
from core.sandbox.errors import SandboxSetupError
if "key" in sys.argv:
    from packages.codeql import cache_integrity
    assert cache_integrity.prepare_for_run()
started = []
real = context.run
context.run = lambda *a, **k: (started.append(a), real(*a, **k))[1]
def answer(ask):
    try:
        ask()
    except SandboxSetupError as error:
        return str(error)
    return ""
early = answer(lambda: require_private_view(stdin=None, key="codeql"))
trials = len(started)
later = answer(lambda: real(["/usr/bin/true"], target=sys.argv[1], output=sys.argv[1],
                            restrict_reads=True, block_network=True, capture_output=True))
print("ANSWER" + json.dumps([early, later, trials]))
"""
_COMMANDS = {
    "scan": ("packages/static-analysis/scanner.py", []),
    "codeql": ("raptor_codeql.py", ["--languages", "python", "--scan-only"]),
    "agentic": ("raptor_agentic.py", ["--no-exploits", "--no-patches"]),
}


@pytest.fixture
def python(tmp_path):
    """Starts code as a user with an own home; ``config`` gives that user a models config."""
    home = tmp_path / "home"
    folder = home / ".config" / "raptor"
    folder.mkdir(parents=True, mode=0o700)
    home.chmod(0o700)
    (tmp_path / "work").mkdir()
    interpreter = stand_in_interpreter(tmp_path / "env", home)
    codeql = tmp_path / "codeql-cli" / "codeql"
    codeql.parent.mkdir()
    codeql.write_text("#!/bin/sh\nexit 1\n")
    codeql.chmod(0o755)

    def start(code, *args, config, stdin=subprocess.DEVNULL):
        if config:
            (folder / "models.json").write_text('{"models": []}')
            (folder / "models.json").chmod(0o600)
        env = {"HOME": str(home), "PATH": f"{interpreter.parent}:/usr/bin:/bin",
               "PYTHONPATH": str(_ROOT), "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8",
               "TMPDIR": str(tmp_path), "RAPTOR_DIR": str(_ROOT), "CODEQL_CLI": str(codeql)}
        return subprocess.run([str(interpreter), "-c", code, *map(str, args)], cwd=_ROOT, env=env,
                              stdin=stdin, capture_output=True, text=True, timeout=180, check=False)
    return start


def _answers(done):
    lines = [line for line in done.stdout.splitlines() if line.startswith("ANSWER")]
    assert lines, done.stderr[-2000:]
    return json.loads(lines[0].removeprefix("ANSWER"))


@pytest.mark.parametrize("config, key, reason", [
    (True, False, "A models config is present. "),
    (False, True, "RAPTOR's own signing key is in use, which protects its saved results. "),
    (True, True, "A models config is present and RAPTOR's own signing key is in use. "),
])
def test_the_early_answer_is_the_later_one_and_names_the_reason(
        python, tmp_path, config, key, reason):
    done = python(_NO_NAMESPACES + _WORKER, tmp_path / "work", *(["key"] if key else []),
                  config=config)
    early, later, _trials = _answers(done)
    assert early == later
    assert reason in early
    assert _private_view.DOCKER_OPTIONS in early or "podman" in early.lower()


@pytest.mark.parametrize("config, key, reason", [
    (True, False, "A models config is present. "),
    (False, True, "RAPTOR's own signing key is in use, which protects its saved results. "),
])
def test_a_host_that_refuses_a_private_sys_is_named(python, tmp_path, mount_view, config, key, reason):
    done = python(_host(_NO_SYSFS) + _WORKER, tmp_path / "work", *(["key"] if key else []),
                  config=config)
    early, later, _trials = _answers(done)
    assert early == ""  # A run whose first parts need no private view still does them.
    assert reason in later
    assert "own view of the filesystem" in later


def test_codeql_says_why_when_the_host_refuses_a_private_sys(python, tmp_path, mount_view):
    done, text, _project = _command(python, tmp_path, _host(_NO_SYSFS), "codeql", config=False)
    assert done.returncode == 3, text[-2000:]
    assert "RAPTOR's own signing key is in use" in text
    assert "A models config is present" not in text


def test_a_refused_input_is_named_together_with_the_host(python, tmp_path):
    ours, theirs = socket.socketpair()
    with ours, theirs:
        done = python(_NO_NAMESPACES + _WORKER, tmp_path / "work", config=True, stdin=theirs)
    early = _answers(done)[0]
    assert "A models config is present. " in early
    assert "input (stdin) is a socket" in early
    assert "< /dev/null" in early


def test_a_refused_input_alone(python, tmp_path, mount_view):
    ours, theirs = socket.socketpair()
    with ours, theirs:
        done = python(_WORKER, tmp_path / "work", config=True, stdin=theirs)
    early, later, _trials = _answers(done)
    assert early == later
    assert "input (stdin) is a socket" in early
    assert "own view of the filesystem" not in early


def test_a_host_that_can_protect_the_keys_gets_no_message(python, tmp_path, mount_view):
    done = python(_WORKER, tmp_path / "work", "key", config=True)
    assert _answers(done) == ["", "", 0]  # Nothing was started in the process itself.


def test_nothing_is_started_without_a_config_or_key(monkeypatch):
    from core.security import operator_folders
    monkeypatch.setattr(operator_folders, "nothing_to_guard", lambda: True)
    monkeypatch.setattr(_private_view, "_ask", lambda *_a, **_k: pytest.fail("started"))
    _private_view.require_private_view()


@pytest.mark.parametrize("container, parts", [
    ("docker", ["seccomp=raptor-seccomp.json", "core/container/raptor-seccomp.json",
                "systempaths=unconfined", "limits of the whole container"]),
    ("podman", ["seccomp=unconfined", "unmask=ALL", "on the host or in a virtual machine"]),
    (None, ["seccomp=raptor-seccomp.json", "newuidmap", "unprivileged user namespaces", "Docker container"]),
])
def test_the_way_out_fits_the_container(monkeypatch, container, parts):
    monkeypatch.setattr(_private_view, "_container", lambda: container)
    text = _private_view.advice()
    for part in (*parts, "docs/sandbox.md"):
        assert part in text
    # Neither less protection nor hiding the config is a way out.
    for part in ("--sandbox", "RAPTOR_CONFIG", "--privileged"):
        assert part not in text


@pytest.mark.parametrize("setting, named", [("1\n", True), ("0\n", False), (None, False)])
def test_the_setting_of_the_host_is_named_if_it_can_be_the_reason(
        monkeypatch, tmp_path, setting, named):
    path = tmp_path / "setting"
    if setting is not None:
        path.write_text(setting)
    monkeypatch.setattr(_private_view, "_APPARMOR_SETTING", str(path))
    assert ("apparmor_restrict_unprivileged_userns is 1" in _private_view.advice()) is named


def _command(python, tmp_path, before, command, *more, file="app.py", **start):
    script, options = _COMMANDS[command]
    project = tmp_path / "project"
    project.mkdir()
    (project / file).write_text("print(1)\n")
    code = before + (
        "import runpy, sys\nsys.argv = sys.argv[1:]\n"
        "sys.path.insert(0, '')\nrunpy.run_path(sys.argv[0], run_name='__main__')\n")
    done = python(code, script, "--repo", project, "--out", tmp_path / "out", *options, *more,
                  **start)
    return done, done.stdout + done.stderr, project


_PASSED = """
from core.sandbox import _private_view
real = _private_view.require_private_view
def passed(**k):
    real(**k)
    print("PASSED THE CHECK", flush=True)
    raise SystemExit(0)
_private_view.require_private_view = passed
"""


@pytest.mark.parametrize("command", ["scan", "agentic"])
def test_a_socket_as_input_does_not_stop_a_command_that_does_not_pass_it_on(
        python, tmp_path, mount_view, command):
    ours, theirs = socket.socketpair()
    with ours, theirs:
        done, output, _project = _command(
            python, tmp_path, _PASSED, command, config=True, stdin=theirs)
    assert "PASSED THE CHECK" in output and done.returncode == 0, output[-3000:]


def test_a_lower_floor_without_a_config_is_not_refused(python, tmp_path):
    done, output, _project = _command(
        python, tmp_path, _NO_NAMESPACES + _PASSED, "scan", "--sandbox-floor", "landlock",
        config=False)
    assert "PASSED THE CHECK" in output and done.returncode == 0, output[-3000:]


_BEFORE_SEMGREP = """
from core.hash import sha256_tree
import core.hash
def reached(*a, **k):
    print("PASSED THE CHECK", flush=True)
    raise SystemExit(0)
core.hash.sha256_tree = reached
"""


def test_a_scan_with_a_codeql_stage_says_it_before_semgrep(python, tmp_path):
    done, output, _project = _command(
        python, tmp_path, _NO_NAMESPACES + _BEFORE_SEMGREP, "scan", "--codeql", config=False)
    assert done.returncode == 3, output[-3000:]
    assert "For the CodeQL stage: RAPTOR's own signing key is in use" in output
    assert "PASSED THE CHECK" not in output
    assert "--sandbox" not in output and "No languages" not in output


@pytest.mark.parametrize("more, stops", [((), False), (("--languages", "python"), True)])
def test_a_project_without_a_codeql_language(python, tmp_path, more, stops):
    """CodeQL starts nothing for it, so Semgrep's results are not given up."""
    done, output, _project = _command(
        python, tmp_path, _NO_NAMESPACES + _BEFORE_SEMGREP, "scan", "--codeql", *more,
        config=False, file="notes.txt")
    assert (done.returncode, "PASSED THE CHECK" in output) == (
        (3, False) if stops else (0, True)), output[-3000:]


def test_codeql_alone_names_a_missing_language_and_not_the_host(python, tmp_path):
    done, output, _project = _command(
        python, tmp_path, _NO_NAMESPACES + "import sys; sys.argv.remove('--languages'); "
        "sys.argv.remove('python')\n", "codeql", config=False, file="notes.txt")
    assert "No CodeQL-supported languages detected" in output, output[-3000:]
    assert done.returncode != 3 and "own view of the filesystem" not in output


def test_the_codeql_question_is_not_asked_beside_an_own_key(monkeypatch, tmp_path):
    """This process has the stricter rules already, so its own answer counts."""
    from core.security import operator_folders
    monkeypatch.setattr(operator_folders, "nothing_to_guard", lambda: False)
    asked = []
    monkeypatch.setattr(_private_view, "_ask", lambda key, **_k: asked.append(key))
    _private_view.require_private_view(key="codeql")
    assert len(asked) == 1
    _private_view.require_codeql_view(lambda: pytest.fail("asked"))
    assert len(asked) == 1


def test_an_undeclared_program_is_not_blamed_on_a_healthy_host(python, tmp_path, mount_view):
    tool = tmp_path / "home" / "tool"
    tool.write_text("#!/bin/sh\nexit 0\n")
    tool.chmod(0o755)
    done = python("""
import sys
from core.sandbox import run
from core.sandbox.errors import SandboxSetupError
try:
    print("RAN", run([sys.argv[2]], target=sys.argv[1], output=sys.argv[1], restrict_reads=True,
                     block_network=True, capture_output=True).returncode)
except SandboxSetupError as error:
    print("REFUSED", error)
""", tmp_path / "work", tool, config=True)
    assert "REFUSED" in done.stdout, done.stdout + done.stderr[-2000:]
    assert "own view of the filesystem" not in done.stdout


def test_a_start_that_failed_for_another_reason_is_not_blamed_on_the_host(
        python, tmp_path, mount_view):
    done = python("""
import errno, sys
from core.sandbox import _spawn, run
from core.sandbox.errors import SandboxSetupError
def fail(*_a, **_k):
    raise OSError(errno.EMFILE, "Too many open files")
_spawn.run_sandboxed = fail
try:
    print("RAN", run(["/usr/bin/true"], target=sys.argv[1], output=sys.argv[1],
                     restrict_reads=True, block_network=True, capture_output=True).returncode)
except SandboxSetupError as error:
    print("REFUSED", error)
""", tmp_path / "work", config=True)
    assert "REFUSED" in done.stdout, done.stdout + done.stderr[-2000:]
    assert "Too many open files" in done.stdout + done.stderr
    assert "own view of the filesystem" not in done.stdout


def test_a_run_below_the_full_level_says_so_once(python, tmp_path):
    # Without a view of its own a command may write to the temporary folder,
    # which must then not hold the home folder.
    done = python("import os, sys; os.environ['TMPDIR'] = sys.argv[1]\n" + _NO_NAMESPACES + """
from core.sandbox import run
for _ in range(2):
    print("RAN", run(["/bin/true"], target=sys.argv[1], output=sys.argv[1],
                     capture_output=True).returncode)
""", tmp_path / "work", config=False)
    assert done.stdout.count("RAN 0") == 2, done.stderr[-2000:]
    assert done.stderr.count("Sandbox level: ") == 1, done.stderr[-2000:]


def test_root_is_told_to_use_an_ordinary_user(monkeypatch, capsys):
    from core.sandbox import _spawn
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(_private_view, "_trial",
                        lambda *_a: _spawn._require_key_mapping_identity())
    assert _private_view._answer("") == 3
    kind, _reason, instructions = json.loads(capsys.readouterr().out)
    assert kind == "PrivateViewRefused"
    assert "ordinary user, not as root" in instructions and "--user" in instructions
    assert "ordinary user" in _private_view.advice()


@pytest.mark.parametrize("refused", [True, False])
def test_notices_wait_until_it_is_not_refused(tmp_path, refused):
    import io
    import logging

    from core.sandbox.errors import PrivateViewRefused
    terminal = io.StringIO()
    log = logging.getLogger("raptor.test_private_view")
    log.propagate = False
    log_file = logging.FileHandler(tmp_path / "log")
    handlers = [logging.StreamHandler(terminal), log_file]
    for handler in handlers:
        log.addHandler(handler)
    try:
        with contextlib.suppress(PrivateViewRefused), _private_view._notices_after():
            log.warning("weaker sandbox")
            assert terminal.getvalue() == ""
            if refused:
                raise PrivateViewRefused("no", "do this")
        assert terminal.getvalue() == ("" if refused else "weaker sandbox\n")
        log.warning("later")
        assert terminal.getvalue().endswith("later\n")
        assert "weaker sandbox" in (tmp_path / "log").read_text()
    finally:
        for handler in handlers:
            log.removeHandler(handler)
        log_file.close()


#: Each module with a signing key that a scan, CodeQL, agentic or audit run can
#: need for the first time after the check.
_KEYS = (
    "core.audit.sweep_checkpoint", "core.coverage.journal_mac", "core.inventory.checklist_frame_mac",
    "core.inventory.checklist_mac", "core.iris.integrity", "core.labeled_attempts.trail_provenance",
    "core.llm.cache_integrity", "core.llm.scorecard.integrity", "core.run.resume_state_provenance",
    "core.run.verdict_mac", "core.sage.rowmac", "core.sandbox.telemetry_mac",
    "core.understand_graph.integrity", "core.witness.provenance",
    "packages.binary_analysis.graph_store", "packages.codeql.cache_integrity",
    "packages.exploitability_validation.trust_consent",
)


@pytest.mark.wall_budget(30.0)  # Its process imports every module that has a key.
def test_every_signing_key_can_still_be_loaded_after_the_check(python, tmp_path, mount_view):
    """A process that has started a sandboxed command may be refused a further key."""
    done = python("""
import importlib, sys
from core.sandbox._private_view import require_private_view
from core.security import mac_key
require_private_view()
print("sealed", mac_key._NORMAL_DENIAL_SEALED)
for name in sys.argv[1:]:
    module = importlib.import_module(name)
    load = getattr(module, "_load_or_create_key", None) or getattr(module, "_load_or_create_provenance_key", None) or module.prepare_for_run
    print(name, bool(load()), flush=True)
""", *_KEYS, config=True)
    assert done.stdout.splitlines() == ["sealed False", *(f"{name} True" for name in _KEYS)], (
        done.stdout + done.stderr[-2000:])


@pytest.mark.parametrize("command", _COMMANDS)
def test_a_command_stops_before_it_works(python, tmp_path, command):
    done, output, project = _command(python, tmp_path, _NO_NAMESPACES, command, config=True)
    assert done.returncode == 3, output[-3000:]
    assert "falling back to" not in output and "Sandbox unavailable" not in output
    assert "Every sandboxed command then needs its own view of the filesystem" in output
    for work in ("LANGUAGE DETECTION", "Starting automated", "RAPTOR AGENTIC"):
        assert work not in output
    assert os.listdir(project) == ["app.py"]
