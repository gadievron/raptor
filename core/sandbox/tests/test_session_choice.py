"""An agent does not choose less protection for the user."""

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import zipfile

import pytest

from core.sandbox import cli, session_choice, state
from core.sandbox.errors import SessionChoiceRefused
from core.security import operator_folders, session_variables
from core.security.session_variables import SetBy

_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def session(monkeypatch):
    monkeypatch.setattr(operator_folders, "in_agent_session", lambda: True)
    monkeypatch.delenv("RAPTOR_ALLOW_DEGRADED_UNTRUSTED", raising=False)


@pytest.fixture
def project(monkeypatch, tmp_path):
    """The active project, whose target is the folder ``code``."""
    from core.project.project import ProjectManager
    monkeypatch.setattr("core.project.project.PROJECTS_DIR", tmp_path / "projects")
    manager = ProjectManager(projects_dir=tmp_path / "projects")
    (tmp_path / "code").mkdir()
    manager.create("p", str(tmp_path / "code"), output_dir=str(tmp_path / "out"))
    manager.set_active("p")
    return manager


def _apply(*options, repo="."):
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo")
    cli.add_cli_args(parser)
    cli.apply_cli_args(parser.parse_args(["--repo", str(repo), *options]), parser=parser)


_WEAKER = [
    ["--sandbox", "network-only"], ["--sandbox=network-only"], ["--sandbox", "target_run"],
    ["--sandbox", "frida"], ["--sandbox=chromium"],
]
_LOWER = [
    ["--sandbox-floor", "landlock"], ["--sandbox-floor=ns-only"], ["--sandbox-fl", "mountless-ns"],
    ["--sandbox-f=landlock"],
]


@pytest.mark.parametrize("options", [
    *_WEAKER,
    *(pytest.param(one, marks=pytest.mark.skipif(sys.platform != "linux", reason="Linux levels"))
      for one in _LOWER)])
def test_a_session_gets_no_weaker_option(session, capsys, options):
    with pytest.raises(SystemExit) as stop:
        _apply(*options)
    assert stop.value.code == 2
    shown = capsys.readouterr().err
    assert "gives less protection than" in shown
    assert "in your own terminal, outside the session" in shown
    assert state._cli_sandbox_profile is None and state._cli_sandbox_floor is None


@pytest.mark.parametrize("options", _WEAKER)
def test_the_own_terminal_keeps_every_profile(monkeypatch, options):
    monkeypatch.setattr(operator_folders, "in_agent_session", lambda: False)
    _apply(*options)
    assert state._cli_sandbox_profile == options[-1].split("=")[-1]


@pytest.mark.parametrize("profile", ["full", "strict", "debug", "rr"])
def test_a_session_keeps_the_other_profiles(session, profile):
    _apply("--sandbox", profile)
    assert state._cli_sandbox_profile == profile


@pytest.mark.skipif(sys.platform != "linux", reason="Linux levels")
class TestLevel:
    @pytest.mark.parametrize("answer", list(SetBy))
    def test_the_variable_counts_only_from_the_front_end(self, session, monkeypatch, caplog, answer):
        from core.sandbox import context, tiers
        monkeypatch.setattr(session_variables, "set_by", lambda _name: answer)
        monkeypatch.setattr(session_variables, "_told", set())
        monkeypatch.setenv("RAPTOR_ALLOW_DEGRADED_UNTRUSTED", "1")
        levels = {context.resolve_untrusted_floor()[0] for _twice in range(2)}
        if answer is SetBy.FRONT_END:
            assert levels == {tiers.ContainmentTier.LANDLOCK_ONLY}
            _apply("--sandbox-floor", "landlock")  # The level that applies already.
        else:
            assert levels == {tiers.ContainmentTier.MOUNT_NS}
            assert caplog.text.count("RAPTOR_ALLOW_DEGRADED_UNTRUSTED is ignored") == 1

    @pytest.mark.parametrize("label, kept", [("landlock", False), ("mount-ns", True)])
    def test_a_project_from_another_registry_lowers_nothing(self, session, project, monkeypatch,
                                                            tmp_path, caplog, label, kept):
        from core.project.trust import active_project_sandbox_floor
        with monkeypatch.context() as own_terminal:
            own_terminal.setattr(operator_folders, "in_agent_session", lambda: False)
            project.update_setting("p", "sandbox-floor", label)
            assert active_project_sandbox_floor() == label
        monkeypatch.setattr(session_variables, "is_users_registry", lambda: True)
        assert active_project_sandbox_floor() == label
        monkeypatch.setattr(session_variables, "is_users_registry", lambda: False)
        assert active_project_sandbox_floor() == (label if kept else None)
        assert ("is ignored" in caplog.text) is not kept

    def test_the_own_terminal_may_lower_it(self, monkeypatch):
        monkeypatch.setattr(operator_folders, "in_agent_session", lambda: False)
        _apply("--sandbox-floor", "landlock")
        assert state._cli_sandbox_floor == "landlock"

    def test_the_highest_is_always_accepted(self, session):
        _apply("--sandbox-floor", "mount-ns")
        assert state._cli_sandbox_floor == "mount-ns"

    def test_the_level_of_the_project_may_be_named_or_raised(self, session, project, tmp_path,
                                                             monkeypatch):
        with monkeypatch.context() as own_terminal:
            own_terminal.setattr(operator_folders, "in_agent_session", lambda: False)
            project.update_setting("p", "sandbox-floor", "ns-only")
        monkeypatch.setattr(session_variables, "is_users_registry", lambda: True)
        for label in ("ns-only", "mountless-ns"):
            _apply("--sandbox-floor", label, repo=tmp_path / "code")
            assert state._cli_sandbox_floor == label
        with pytest.raises(SystemExit):
            _apply("--sandbox-floor", "landlock", repo=tmp_path / "code")
        with pytest.raises(SystemExit):  # The setting is for the project's target only.
            _apply("--sandbox-floor", "ns-only", repo=tmp_path)

    def test_a_project_keeps_its_level(self, session, project, monkeypatch):
        with pytest.raises(SessionChoiceRefused, match="less protection"):
            project.update_setting("p", "sandbox-floor", "landlock")
        assert project.load("p").get_setting("sandbox-floor") is None
        project.update_setting("p", "sandbox-floor", "mount-ns")
        assert project.remove_setting("p", "sandbox-floor")  # The same level without it.

        project.update_setting("p", "sandbox-floor", "mount-ns")
        from core.sandbox.tiers import ContainmentTier
        monkeypatch.setattr(session_choice, "_level_without_choice",
                            lambda: ContainmentTier.LANDLOCK_ONLY)
        with pytest.raises(SessionChoiceRefused, match="Without the setting"):
            project.remove_setting("p", "sandbox-floor")
        assert project.load("p").get_setting("sandbox-floor") == "mount-ns"

    @pytest.mark.parametrize("change, command", [
        (lambda project: project.update_setting("p", "sandbox-floor", "landlock"),
         ["set", "sandbox-floor", "landlock", "p"]),
        (lambda project: project.remove_setting("p", "sandbox-floor"),
         ["unset", "sandbox-floor", "p"]),
    ])
    def test_the_command_for_the_terminal_names_the_project(self, session, project, monkeypatch,
                                                            change, command):
        project.update_setting("p", "sandbox-floor", "mount-ns")
        from core.sandbox.tiers import ContainmentTier
        monkeypatch.setattr(session_choice, "_level_without_choice",
                            lambda: ContainmentTier.LANDLOCK_ONLY)
        with pytest.raises(SessionChoiceRefused) as refused:
            change(project)
        shown = refused.value.instructions.splitlines()[-1]
        assert shlex.split(shown) == [str(_ROOT / "bin/raptor"), "project", *command]

    @pytest.mark.parametrize("in_session, without, refused", [
        (True, "landlock", True), (True, "mount-ns", False), (False, "landlock", False)])
    @pytest.mark.parametrize("change, command", [
        (lambda project: project.delete("p"), ["delete", "p"]),
        (lambda project: project.delete("p", purge=True, force=True),
         ["delete", "--purge", "--force", "p"]),
        (lambda project: project.rename("p", "q"), ["rename", "p", "q"]),
    ])
    def test_a_project_with_a_raised_level_keeps_its_name(
            self, project, monkeypatch, tmp_path, change, command, in_session, without, refused):
        from core.project import project as model
        from core.sandbox.tiers import label_tier
        monkeypatch.setattr(model, "DEFAULT_OUTPUT_BASE", tmp_path)
        project.update_setting("p", "sandbox-floor", "mount-ns")
        monkeypatch.setattr(operator_folders, "in_agent_session", lambda: in_session)
        monkeypatch.setattr(session_choice, "_level_without_choice", lambda: label_tier(without))
        if refused:
            with pytest.raises(SessionChoiceRefused, match="more protection") as refusal:
                change(project)
            shown = refusal.value.instructions.splitlines()[-1]
            assert shlex.split(shown) == [str(_ROOT / "bin/raptor"), "project", *command]
        else:
            change(project)
        assert (project.load("p") is not None) is refused

    @pytest.mark.parametrize("in_session, without, refused", [
        (True, "landlock", True), (True, "mount-ns", False), (False, "landlock", False)])
    def test_an_import_does_not_replace_a_raised_level(
            self, project, monkeypatch, tmp_path, in_session, without, refused):
        """And it takes no level from the archive."""
        from core.project import project as model
        from core.project.export import import_project
        from core.sandbox.tiers import label_tier
        project.update_setting("p", "sandbox-floor", "mount-ns")
        monkeypatch.setattr(operator_folders, "in_agent_session", lambda: in_session)
        monkeypatch.setattr(session_choice, "_level_without_choice", lambda: label_tier(without))
        monkeypatch.setattr(model, "DEFAULT_OUTPUT_BASE", tmp_path / "imported")
        archive = tmp_path / "p.zip"
        with zipfile.ZipFile(archive, "w") as content:
            content.writestr("p/.project.json", json.dumps({
                "name": "p", "target": "/other", "settings": {"sandbox-floor": "landlock"}}))
            content.writestr("p/data", "new")
        def replace():
            import_project(archive, project.projects_dir, output_base=tmp_path / "imported",
                           force=True)
        if refused:
            with pytest.raises(SessionChoiceRefused) as refusal:
                replace()
            assert refusal.value.instructions.endswith(
                shlex.join(["project", "import", "--force", str(archive)]))
        else:
            replace()
        assert (project.load("p").target == "/other") is not refused
        assert project.load("p").get_setting("sandbox-floor") == ("mount-ns" if refused else None)

    def test_other_settings_are_not_affected(self, session, project):
        project.update_setting("p", "notes", "text")
        assert project.remove_setting("p", "notes")


@pytest.mark.skipif(sys.platform != "linux", reason="needs process names")
@pytest.mark.parametrize("name, code, refused", [("claude", 2, True), ("codex", 2, True),
                                                 ("terminal", None, False)])
def test_a_real_scan_names_the_command_to_type(tmp_path, name, code, refused):
    missing = tmp_path / "no project"
    done = subprocess.run(
        [sys.executable, str(_ROOT / "core/testing/front_end.py"), "--name", name, "--",
         sys.executable, str(_ROOT / "raptor.py"), "scan", "--repo", str(missing),
         "--sandbox-fl", "landlock"],
        cwd=tmp_path, env=dict(os.environ, HOME=str(tmp_path)), stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=120)
    shown = done.stdout + done.stderr
    assert ("gives less protection than" in shown) is refused, shown
    if refused:
        assert done.returncode == code
        command = f"python3 {shlex.join([str(_ROOT / 'raptor.py'), 'scan', '--repo', str(missing)])}"
        assert f"cd {shlex.quote(str(tmp_path))}\n" in shown
        assert f"{command} --sandbox-fl landlock" in shown


@pytest.mark.skipif(sys.platform != "linux", reason="needs process names")
@pytest.mark.parametrize("profile", ["frida", "target_run", "network-only"])
def test_raptors_own_code_keeps_its_profiles_in_a_session(tmp_path, profile):
    from core.sandbox import check_net_available
    from core.testing.stand_in_account import stand_in_interpreter
    if profile == "network-only" and not check_net_available():
        pytest.skip("needs network namespaces")
    (tmp_path / "home").mkdir()
    python = stand_in_interpreter(tmp_path / "python", tmp_path / "home")
    code = ("import sys; from core.sandbox import run; from core.sandbox.session_choice import in_session; "
            "assert in_session(); sys.exit(run(['true'], profile=sys.argv[1], target=sys.argv[2], "
            "output=sys.argv[2]).returncode)")
    (tmp_path / "work").mkdir()
    (tmp_path / "scratch").mkdir()  # Beside the home, as on a real computer.
    done = subprocess.run(
        [sys.executable, str(_ROOT / "core/testing/front_end.py"), "--",
         str(python), "-c", code, profile, str(tmp_path / "work")],
        cwd=_ROOT, env={"PATH": os.environ["PATH"], "HOME": str(tmp_path / "home"),
                        "TMPDIR": str(tmp_path / "scratch"), "PYTHONPATH": str(_ROOT)},
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr


def test_every_command_that_takes_a_profile_asks():
    """A new parser with its own ``--sandbox`` has to ask as well."""
    takes = re.compile(r"""add_argument\(\s*["']--sandbox(-floor)?["']""")
    asks = re.compile(r"\bapply_cli_args\(|session_choice\.check_profile\(")
    # It reads the option only to look at the host; the scanner then asks.
    known = {"core/sandbox/preflight.py"}
    missing = []
    for top in ("core", "packages", "libexec", "bin"):
        for path in (_ROOT / top).rglob("*"):
            name = path.relative_to(_ROOT).as_posix()
            if "/tests/" in name or path.suffix not in ("", ".py") or not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            if takes.search(text) and not asks.search(text) and name not in known:
                missing.append(name)
    assert missing == []


_CONSENT_SCRIPTS = {
    "wsl": ["libexec/raptor-wsl-consent", "grant"],
}


@pytest.mark.skipif(sys.platform != "linux", reason="needs process names")
@pytest.mark.parametrize("name", ["claude", "codex"])
@pytest.mark.parametrize("script", _CONSENT_SCRIPTS)
def test_a_session_records_no_consent(tmp_path, script, name):
    import pty

    from core.testing.stand_in_account import stand_in_interpreter
    home = tmp_path / "home"
    home.mkdir()
    command, *options = _CONSENT_SCRIPTS[script]
    ours, terminal = pty.openpty()
    try:
        done = subprocess.run(
            [sys.executable, str(_ROOT / "core/testing/front_end.py"), "--name", name, "--",
             str(stand_in_interpreter(tmp_path, home)), "-I", str(_ROOT / command), *options],
            env=dict(os.environ, HOME=str(home), _RAPTOR_TRUSTED="1"), stdin=terminal,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60)
    finally:
        os.close(ours)
        os.close(terminal)
    assert done.returncode == 3, done.stdout
    assert "because only you can choose less protection" in done.stdout
    assert "outside the session" in done.stdout
    assert [path for path in home.rglob("*") if path.is_file()] == []


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="needs process names")
@pytest.mark.parametrize("name", ["claude", "codex", "terminal"])
def test_only_the_user_runs_frida_without_a_sandbox(tmp_path, name):
    from core.testing.stand_in_account import stand_in_interpreter
    tools, home = tmp_path / "tools", tmp_path / "home"
    tools.mkdir()
    home.mkdir()
    # The capture itself is replaced: nothing is attached to.
    (tools / "python3").write_text(
        '#!/bin/sh\ncase "$*" in *packages.frida.cli*) echo "started: $*"; exit 0;; esac\n'
        f'exec {shlex.quote(str(stand_in_interpreter(tmp_path, home)))} "$@"\n')
    (tools / "python3").chmod(0o755)
    output = tmp_path / "run folder"
    done = subprocess.run(
        [sys.executable, str(_ROOT / "core/testing/front_end.py"), "--name", name, "--",
         str(_ROOT / "libexec/raptor-frida"), "--target", "999999999", "--template", "api-trace",
         "--unsafe-attach", "--out", str(output)],
        env={"PATH": f"{tools}:{os.environ['PATH']}", "HOME": str(home),
             "TMPDIR": str(tmp_path), "_RAPTOR_TRUSTED": "1"}, cwd=_ROOT,
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    if name == "terminal":
        assert done.returncode == 0, done.stderr
        assert "started: " in done.stdout and "--unsafe-attach" in done.stdout
        return
    assert done.returncode == 3, done.stderr
    assert "started: " not in done.stdout and not output.exists()
    assert "because only you can choose less protection" in done.stderr
    assert (f"    cd {_ROOT}\n    {_ROOT}/bin/raptor frida --target 999999999 "
            f"--template api-trace --unsafe-attach --out '{output}'") in done.stderr


@pytest.mark.parametrize("command", ["frida", "binary"])
def test_a_direct_unsafe_attach_is_refused(session, monkeypatch, capsys, tmp_path, command):
    monkeypatch.chdir(tmp_path)
    if command == "frida":
        from packages.frida import cli as frida
        monkeypatch.setattr(frida, "run", lambda *_a, **_k: pytest.fail("started"))
        main, options = frida.main, ["--target", "999999999", "--template", "api-trace", "--out", "o"]
    else:
        from packages.binary_analysis import cli as binary
        monkeypatch.setattr(binary, "_run_runtime", lambda _args: pytest.fail("started"))
        main, options = binary.main, ["runtime", "999999999"]
    assert main([*options, "--unsafe-attach"]) == 3
    # "raptor binary" would start a session where Claude Code is installed.
    start = f"{_ROOT}/bin/raptor frida" if command == "frida" else f"python3 {_ROOT}/raptor.py binary"
    assert f"{start} {' '.join(options)} --unsafe-attach" in capsys.readouterr().err


@pytest.mark.linux_native  # The simulated Mac has no module for its proxy settings.
@pytest.mark.parametrize("seen_by", ["scanner", "its parent"])
def test_the_browser_keeps_its_sandbox_in_a_session(monkeypatch, capsys, seen_by):
    from packages.web import scanner
    monkeypatch.setattr(operator_folders, "in_agent_session", lambda: seen_by == "scanner")
    monkeypatch.setattr(sys, "argv", ["scanner.py", "--url", "https://target.invalid", "--browser",
                                      "--allow-unsandboxed-chromium",
                                      *(["--agent-session", "yes"] if seen_by == "its parent" else [])])
    with pytest.raises(SystemExit) as stopped:
        scanner.main()
    assert stopped.value.code == 2
    assert "--allow-unsandboxed-chromium lets the browser run without its own sandbox" in capsys.readouterr().err


def test_a_terminal_that_cannot_be_told_from_a_session_says_why(monkeypatch):
    from core.security import operator_folders
    for name in operator_folders._SESSION_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    def hidden(_pid):
        raise FileNotFoundError
    monkeypatch.setattr(operator_folders, "_process_above", hidden)
    monkeypatch.setattr(sys, "platform", "linux")
    assert operator_folders.agent_session_found() is None
    monkeypatch.setattr(operator_folders, "in_agent_session", lambda: True)  # As without the fixture.
    with pytest.raises(SessionChoiceRefused, match="ask the administrator .*hidepid"):
        session_choice.check_consent("This")


def test_frida_accepts_no_shortened_option(tmp_path):
    """The wrapper would not see it, and the record would name a bypass that never was."""
    from packages.frida import cli as frida
    with pytest.raises(SystemExit):
        frida.main(["--target", "999999999", "--template", "api-trace", "--out", str(tmp_path / "o"),
                    "--unsafe-att"])


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="needs process names")
@pytest.mark.parametrize("name", ["claude", "codex", "terminal"])
def test_a_direct_start_of_frida_beside_the_sandbox(tmp_path, name):
    """Nothing that an agent can set makes the program believe it is in the sandbox."""
    from core.testing.stand_in_account import stand_in_interpreter
    home = tmp_path / "home"
    home.mkdir()
    # The target does not exist, so nothing is ever attached to.
    done = subprocess.run(
        [sys.executable, str(_ROOT / "core/testing/front_end.py"), "--name", name, "--",
         str(stand_in_interpreter(tmp_path, home)), "-P", "-m", "packages.frida.cli",
         "--target", "999999999", "--template", "api-trace", "--out", str(tmp_path / "out")],
        env={"PATH": os.environ["PATH"], "HOME": str(home), "TMPDIR": str(tmp_path),
             "PYTHONPATH": str(_ROOT), "RAPTOR_DIR": str(_ROOT), "_RAPTOR_TRUSTED": "1"},
        cwd=_ROOT, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    refused = f"{_ROOT}/bin/raptor frida --target 999999999 --template api-trace --out" in done.stderr
    assert refused == (name != "terminal"), done.stderr
    if refused:
        assert done.returncode == 3 and not (tmp_path / "out").exists(), done.stderr


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="no sandbox")
@pytest.mark.parametrize("options", [[], ["--spawn"]])
def test_frida_in_its_sandbox_sees_that_it_is_there(tmp_path, options):
    from core.testing.stand_in_account import stand_in_interpreter
    from packages.frida.attach_choice import reads_are_restricted
    assert not reads_are_restricted()
    home, out = tmp_path / "home", tmp_path / "out"
    home.mkdir()
    out.mkdir()
    # The place of the CLI is taken by a program that only asks the question.
    ask = ("from packages.frida.attach_choice import reads_are_restricted; "
           "print('restricted:', reads_are_restricted())")
    python = str(stand_in_interpreter(tmp_path, home))
    done = subprocess.run(
        [python, "-P", "-m", "packages.frida.sandboxed",
         *options, "--out", str(out), "--", python, "-P", "-c", ask],
        env={"PATH": os.environ["PATH"], "HOME": str(home), "TMPDIR": str(tmp_path),
             "PYTHONPATH": str(_ROOT), "RAPTOR_DIR": str(_ROOT)},
        cwd=_ROOT, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    assert "restricted: True" in done.stdout, done.stdout + done.stderr


@pytest.mark.skipif(sys.platform != "linux", reason="reads the Linux mount table")
@pytest.mark.parametrize(("root_folder", "has_root_home", "inside"), [
    ("tmpfs", False, True), ("tmpfs", True, False), ("ext4", False, False)])
def test_a_sandbox_without_landlock_is_known_by_its_root(monkeypatch, root_folder, has_root_home, inside):
    from packages.frida import attach_choice
    monkeypatch.setattr(attach_choice.os, "listdir", lambda _path: [])
    monkeypatch.setattr(attach_choice.os.path, "lexists", lambda _path: has_root_home)
    monkeypatch.setattr(attach_choice.Path, "read_text", lambda *_a, **_k: (
        f"30 1 0:26 / / rw - {root_folder} none rw\n31 30 0:27 / /run rw - tmpfs none rw\n"))
    assert attach_choice.reads_are_restricted() is inside


@pytest.mark.skipif(sys.platform != "linux", reason="Landlock is part of Linux")
@pytest.mark.parametrize(("in_session", "landlock", "own_view", "target", "started"), [
    (True, False, True, "1234", False), (True, True, True, "1234", True),
    (False, False, True, "1234", True), (True, False, True, "/bin/true", True),
    (True, False, False, "/bin/true", False)])
def test_a_session_gets_no_frida_without_file_limits(
        monkeypatch, capsys, tmp_path, in_session, landlock, own_view, target, started):
    from core.sandbox import SANDBOX_ENGAGE_EXIT_CODE, landlock as rules
    from packages.frida import sandboxed
    monkeypatch.setattr(operator_folders, "in_agent_session", lambda: in_session)
    monkeypatch.setattr(rules, "check_landlock_available", lambda: landlock)
    monkeypatch.setattr(sandboxed, "_isolated_view_available", lambda: own_view)
    monkeypatch.setenv("RAPTOR_DIR", str(_ROOT))
    launched = []
    monkeypatch.setattr(sandboxed, "_launch", lambda *_a: launched.append(1) or argparse.Namespace(returncode=0))
    spawn = ["--spawn"] if target.startswith("/") else []
    out = ["--out", str(tmp_path)]
    monkeypatch.setattr(sys, "argv", ["sandboxed", *spawn, *out, "--",
                                      "python3", "-P", "-m", "packages.frida.cli", "--target", target, *out])
    assert sandboxed.main() == (0 if started else SANDBOX_ENGAGE_EXIT_CODE)
    assert bool(launched) == started
    said = capsys.readouterr().err
    assert ("no Landlock" in said and f"{_ROOT}/bin/raptor frida --target {target}\n" in said) != started
    # Whoever let RAPTOR start the program already is not told to do so.
    assert ("let RAPTOR start the program" in said) == (not started and not spawn)
