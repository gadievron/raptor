"""libexec/raptor-run-sandboxed under the folder rules, with real programs.

Every file marked as a login here is a planted dummy in a temporary home.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from core.testing.standalone_cli import standalone_cli_env

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "libexec" / "raptor-run-sandboxed"
FRONT_END = REPO_ROOT / "core" / "testing" / "front_end.py"
DUMMY = "planted-dummy-login"


@pytest.fixture
def place(tmp_path):
    home = tmp_path / "users" / "me"
    for name in (".claude", "project/bin"):
        (home / name).mkdir(parents=True)
    login = home / ".claude" / "login"
    login.write_text(DUMMY)
    (tmp_path / "out").mkdir()
    return tmp_path, home, login


def _run(place, *args, cwd=None, env=None, script=SCRIPT):
    """Run *script* where project/ and out/ are permitted.

    What is refused below is therefore refused despite permission.
    """
    tmp, home, _login = place
    out, project = tmp / "out", home / "project"
    cwd = cwd or out
    base = {key: value for key, value in os.environ.items()
            if key not in ("OUTPUT_DIR", "RAPTOR_CONFIG")}
    with standalone_cli_env(env=base) as environment:
        # The planted home replaces the helper's empty one.
        environment |= {
            "HOME": str(home), "_RAPTOR_TRUSTED": "1",
            "XDG_DATA_HOME": str(home / ".local" / "share"),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "RAPTOR_REGISTRY_HOME": str(home / ".raptor"),
            "RAPTOR_OUT_DIR": str(project if cwd == out else out), **(env or {})}
        # In a session where it can be examined, else in a plain shell.
        session = [str(FRONT_END), "--folder", str(project), "--output", str(out),
                   "--"] if sys.platform == "linux" else []
        return subprocess.run(
            [sys.executable, *session, str(script), *map(str, args)], cwd=str(cwd),
            env=environment, capture_output=True, text=True, timeout=120,
            stdin=subprocess.DEVNULL, check=False)


def _refused(result, *words):
    assert result.returncode == 1, result.stderr
    assert DUMMY not in result.stdout + result.stderr
    for word in words:
        assert word in result.stderr


def test_input_files_from_a_protected_place_are_refused(place):
    tmp, home, login = place
    out = tmp / "out"
    link = home / "project" / "link"
    link.symlink_to(login)
    hard = home / "project" / "hard"
    os.link(login, hard)
    for name, word in ((login, "inside"), (link, "link"), (hard, "more than one")):
        _refused(_run(place, "--output-dir", out, "--stdin-file", name, "cat"),
                 "--stdin-file", word)
        _refused(_run(place, "--output-dir", out, "--argv-file", name),
                 "--argv-file", word)


def test_folders_that_expose_a_login_are_refused(place):
    tmp, home, login = place
    for folder in (home, home.parent, login.parent):
        _refused(_run(place, "--output-dir", folder, "cat", login), "--output-dir")
        _refused(_run(place, "cat", login, env={"OUTPUT_DIR": str(folder)}),
                 "OUTPUT_DIR env var")
        _refused(_run(place, "--output-dir", tmp / "out", "cat", login, cwd=folder),
                 "working folder")


@pytest.mark.usefixtures("mount_view")
def test_program_outside_the_view_cannot_read_a_login(place):
    # Such a program runs on the backend that shows host files by name.
    tmp, home, login = place
    out = tmp / "out"
    own = home / "project" / "bin" / "own-cat"
    script = out / "script"
    if sys.platform == "linux":
        shutil.copy("/bin/cat", own)
        script.write_text(f"#!{own}\n")
    else:  # macOS may not run a copy of a system program, nor use a script as interpreter.
        for program in (own, script):
            program.write_text('#!/bin/sh\nexec /bin/cat "$@"\n')
    for program in (own, script):
        program.chmod(0o755)
    allowed = out / "allowed"
    allowed.write_text("allowed-content")
    for program in (own, script):
        control = _run(place, "--output-dir", out, program, allowed)
        assert control.returncode == 0, (program, control.stderr)
        expected = "allowed-content"
        if sys.platform == "linux" and program == script:
            expected = f"#!{own}\n{expected}"
        assert control.stdout == expected, (program, control.stderr)
        result = _run(place, "--output-dir", out, program, login)
        assert DUMMY not in result.stdout + result.stderr
        assert result.returncode != 0, (program, result.stdout, result.stderr)
    in_login_folder = login.parent / "own-cat"
    shutil.copy("/bin/cat", in_login_folder)
    _refused(_run(place, "--output-dir", out, in_login_folder, login), "program")


@pytest.mark.usefixtures("mount_view")
def test_an_input_beside_the_run_still_works(place):
    tmp, home, _login = place
    data = home / "project" / "crash"
    data.write_text("crash-input")
    command = home / "project" / "argv.json"
    command.write_text(json.dumps(["/bin/cat"]))
    result = _run(place, "--output-dir", tmp / "out",
                  "--argv-file", command, "--stdin-file", data)
    assert (result.returncode, result.stdout) == (0, "crash-input"), result.stderr


@pytest.mark.usefixtures("mount_view")
def test_runs_from_the_checkout_and_writes_only_its_output(place):
    tmp, _home, _login = place
    result = _run(place, "--output-dir", tmp / "out", "sh", "-c",
                  "echo built > \"$1/result\"; echo x > planted", "sh", tmp / "out",
                  cwd=REPO_ROOT)
    assert (tmp / "out" / "result").read_text() == "built\n", result.stderr
    assert not (REPO_ROOT / "planted").exists()


def test_the_installation_cannot_be_the_output_folder(place):
    for folder in (REPO_ROOT, REPO_ROOT / "libexec"):
        _refused(_run(place, "--output-dir", folder, "true"), "installation")


@pytest.fixture(autouse=True)
def config(place):
    """The limits apply beside a models config."""
    path = place[1] / ".config" / "raptor" / "models.json"
    path.parent.mkdir(parents=True, mode=0o700)
    path.write_text(json.dumps({"models": [], "note": DUMMY}))
    path.chmod(0o600)
    return path


@pytest.mark.wall_budget(45.0)  # Several real starts of the wrapper; slow on macOS.
@pytest.mark.usefixtures("mount_view")
def test_works_beside_a_models_config_and_cannot_read_it(place, config):
    tmp, home, login = place
    out = tmp / "out"
    # In a permitted folder; the working folder is another one.
    source = (home / "project" if sys.platform == "linux" else out) / "poc.c"
    source.write_text("int main(void) { return 7; }\n")
    if shutil.which("gcc"):
        built = _run(place, "--output-dir", out, "gcc", "-o", out / "poc", source)
        assert built.returncode == 0, built.stderr
        assert _run(place, "--output-dir", out, out / "poc").returncode == 7
    for protected in (config, login):
        result = _run(place, "--output-dir", out, "cat", protected)
        assert result.returncode == 1, result.stderr
        assert DUMMY not in result.stdout + result.stderr
        assert "cannot read here" in result.stderr
    _refused(_run(place, "--output-dir", out, "--stdin-file", config, "cat"), "inside")


@pytest.mark.usefixtures("mount_view")
def test_observe_works_beside_a_models_config_and_cannot_read_it(place, config):
    from core.sandbox.ptrace_probe import check_ptrace_available
    if sys.platform != "linux" or not check_ptrace_available():
        pytest.skip("observing needs ptrace")
    tmp, home, login = place
    data = home / "project" / "data"
    data.write_text("text")
    observe = REPO_ROOT / "libexec" / "raptor-sandbox-observe"
    probe = tmp / "out" / "probe"
    result = _run(place, "--json", "--out", probe, "--", "/bin/cat", data,
                  script=observe)
    assert result.returncode == 0, result.stderr
    profile = json.loads(result.stdout)
    assert str(data) in profile["paths_read"]
    assert profile["nonce_trusted"] and profile["reads_restricted"]
    result = _run(place, "--out", probe, "--", "/bin/cat", config, script=observe)
    assert result.returncode == 1
    assert DUMMY not in result.stdout + result.stderr
    assert "cannot read here" in result.stderr
    for option, folder in (("--out", home), ("--out", config.parent),
                           ("--target", login.parent), ("--target", home)):
        result = _run(place, option, folder, "--", "/bin/cat", login, script=observe)
        assert result.returncode == 2, result.stderr
        assert option in result.stderr
        assert DUMMY not in result.stdout + result.stderr


@pytest.mark.usefixtures("mount_view")
def test_a_missing_program_is_named(place):
    result = _run(place, "--output-dir", place[0] / "out", "no-such-program")
    assert result.returncode == 2
    assert "'no-such-program' was not found on PATH" in result.stderr


@pytest.mark.linux_native
def test_a_host_without_a_mount_view(place, config):
    """Beside a config the program is not started. Without one it runs."""
    from core.sandbox import check_landlock_available, check_mount_available
    if check_mount_available() or not check_landlock_available():
        pytest.skip("the host has a mount view, or no Landlock")
    tmp = place[0]
    data = tmp / "out" / "data"
    data.write_text("text")
    temporary = tmp / "temporary"
    temporary.mkdir()
    command = ("--output-dir", tmp / "out", "cat", data)
    result = _run(place, *command, env={"TMPDIR": str(temporary)})
    assert (result.returncode, result.stdout) == (3, ""), result.stderr
    assert "Every sandboxed command then needs its own view of the filesystem" in result.stderr
    config.unlink()
    result = _run(place, *command, env={"TMPDIR": str(temporary)})
    assert (result.returncode, result.stdout) == (0, "text"), result.stderr


def test_landlock_rule_follows_the_checked_folder(tmp_path):
    from core.sandbox.landlock import _resolve_grant_paths
    from core.sandbox.work_dir import adopt_subdir_identity
    folder, other = tmp_path / "folder", tmp_path / "other"
    folder.mkdir()
    other.mkdir()
    info = folder.stat()
    adopt_subdir_identity({"path": str(folder), "walk_path": str(folder),
                           "st_dev": info.st_dev, "st_ino": info.st_ino})
    assert _resolve_grant_paths([str(folder)], kind="writable") == [str(folder)]
    folder.rename(tmp_path / "moved")
    folder.symlink_to(other)
    with pytest.raises(OSError, match="replaced"):
        _resolve_grant_paths([str(folder)], kind="writable")


@pytest.mark.linux_native
@pytest.mark.credential_free_process
def test_the_mount_view_can_be_required(tmp_path, monkeypatch):
    """Without another limit on reads, a weaker sandbox is not enough."""
    from core.sandbox import context, probes
    from core.sandbox.errors import SandboxFloorError
    for module in (context, probes):
        monkeypatch.setattr(module, "check_mount_available", lambda *_a, **_k: False)

    def run(name, **options):
        with context.sandbox(target=str(tmp_path), output=str(tmp_path),
                             block_network=True) as sandboxed:
            return sandboxed(["touch", str(tmp_path / name)], timeout=60, **options)

    run("allowed")
    assert (tmp_path / "allowed").exists()
    with pytest.raises(SandboxFloorError):
        run("refused", require_mount_view=True)
    assert not (tmp_path / "refused").exists()
