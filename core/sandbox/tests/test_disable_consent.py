"""Who may switch the sandbox off with `--no-sandbox` / `--sandbox none`.

The user may, on any command or by starting the session that way. An agent may
not add the option by itself. A refused request stops the run.
"""

import argparse
import os
import subprocess
import sys
from pathlib import Path

import pytest

from core.sandbox import (
    add_cli_args,
    apply_cli_args,
    keeps_exploits_contained,
    options_for_workers,
    set_cli_profile,
    state,
)
from core.sandbox import disable_consent as dc
from core.sandbox.errors import SandboxDisableRefusedError, SandboxSetupError

REPO_ROOT = Path(__file__).resolve().parents[3]
SUPERVISOR = "python3 -I -B /r/core/security/scratch_supervisor.py"


def _apply(*flags, parser=True):
    made = argparse.ArgumentParser()
    add_cli_args(made)
    args = made.parse_args(flags)
    apply_cli_args(args, parser=made if parser else None)
    return args


@pytest.fixture
def place(monkeypatch):
    """Say where the command runs and what is above the front end."""
    def put(*, session, above=""):
        monkeypatch.delenv("RAPTOR_PARENT_WATCHDOG", raising=False)
        monkeypatch.setattr(dc, "_in_agent_session", lambda: session)
        monkeypatch.setattr(dc, "_started_by", lambda: above)
    return put


class TestUser:
    @pytest.mark.parametrize("flags", [["--no-sandbox"], ["--sandbox", "none"]])
    def test_own_command_is_warned_and_obeyed(self, place, capsys, flags):
        place(session=False)
        _apply(*flags)
        assert state._cli_sandbox_disabled
        assert state._cli_sandbox_disable_consent == "user"
        shown = capsys.readouterr().err
        assert shown.count(dc.WARNING) == 1
        assert dc.EXPLOITS_KEPT in shown

    def test_without_the_option_nothing_changes(self, place):
        place(session=False, above=f"{SUPERVISOR} --without-sandbox --metadata m -- x")
        _apply()
        assert not state._cli_sandbox_disabled

    def test_worker_programs_do_not_repeat_the_warning(self, place, capsys, monkeypatch):
        place(session=False)
        monkeypatch.setenv("RAPTOR_PARENT_WATCHDOG", "1")
        _apply("--no-sandbox")
        assert dc.WARNING not in capsys.readouterr().err

    def test_exploits_keep_the_sandbox_unless_named(self, place, capsys):
        place(session=False)
        assert not keeps_exploits_contained()
        _apply("--no-sandbox")
        assert keeps_exploits_contained()
        _apply("--no-sandbox", "--no-sandbox-for-exploits")
        assert not keeps_exploits_contained()
        assert dc.EXPLOITS_TOO in capsys.readouterr().err

    def test_exploit_option_alone_is_an_error(self, place):
        place(session=False)
        with pytest.raises(SystemExit):
            _apply("--no-sandbox-for-exploits")


class TestSession:
    def test_started_without_the_sandbox(self, place, capsys):
        place(session=True, above=f"{SUPERVISOR} --without-sandbox --metadata m -- x")
        args = _apply()
        assert args.no_sandbox is True  # Passed on to worker programs.
        assert state._cli_sandbox_disable_consent == "session"
        assert dc.WARNING in capsys.readouterr().err

    @pytest.mark.parametrize("flags", [
        ["--sandbox", "full"], ["--audit"], ["--sandbox-readable-path", "/usr"]])
    def test_own_sandbox_setting_wins(self, place, flags):
        place(session=True, above=f"{SUPERVISOR} --without-sandbox --metadata m -- x")
        _apply(*flags)
        assert not state._cli_sandbox_disabled

    @pytest.mark.parametrize("above", [
        "", "-bash", f"{SUPERVISOR} --metadata m -- /bin/bash raptor --no-sandbox",
        f"{SUPERVISOR} --metadata m -- raptor {SUPERVISOR} --without-sandbox x",
        "raptor --without-sandbox"])
    @pytest.mark.parametrize("flags", [["--no-sandbox"], ["--sandbox", "none"]])
    def test_agent_is_refused_in_any_other(self, place, capsys, monkeypatch, flags, above):
        place(session=True, above=above)
        monkeypatch.setenv(dc.BANNER_ENV_VAR, "1")
        with pytest.raises(SystemExit) as stopped:
            _apply(*flags)
        assert stopped.value.code == 2
        assert "start the session with: raptor --no-sandbox" in " ".join(
            capsys.readouterr().err.split())
        assert not state._cli_sandbox_disabled
        _apply()
        assert not state._cli_sandbox_disabled

    def test_refusal_keeps_the_earlier_choice(self, place):
        place(session=True)
        set_cli_profile("full")
        with pytest.raises(SandboxDisableRefusedError):
            _apply("--no-sandbox", parser=False)
        assert state._cli_sandbox_profile == "full"
        assert state._cli_sandbox_disable_consent is None

    def test_refusal_passes_a_broad_except(self):
        assert issubclass(SandboxDisableRefusedError, SandboxSetupError)
        assert not issubclass(SandboxDisableRefusedError, Exception)

    def test_doubt_refuses(self, monkeypatch):
        def unknown():
            raise OSError("no process table")
        monkeypatch.setattr(dc, "_in_agent_session", unknown)
        assert dc.resolve_disable_consent() is None
        assert not dc.session_without_sandbox()

    @pytest.mark.parametrize("options, answer", [
        (["--without-sandbox", "--metadata", "m"], "session"), (["--metadata", "m"], "None")])
    def test_real_processes(self, tmp_path, options, answer):
        """Supervisor, front end and command as separate programs."""
        supervisor = tmp_path / "core/security/scratch_supervisor.py"
        supervisor.parent.mkdir(parents=True)
        supervisor.write_text(
            "import subprocess, sys\n"
            "sys.exit(subprocess.call(sys.argv[sys.argv.index('--') + 1:]))\n")
        # A shell keeps the name that it is started with. Python on macOS starts
        # another program of its own, which is then called Python.
        claude = tmp_path / "claude"
        claude.symlink_to("/bin/bash")
        ask = ("import sys; sys.path.insert(0, sys.argv[1])\n"
               "from core.sandbox import disable_consent as dc\n"
               "print(dc.resolve_disable_consent())")
        front_end = '"$@"; exit $?'
        done = subprocess.run(
            [sys.executable, str(supervisor), *options, "--", str(claude), "-c", front_end, "claude",
             sys.executable, "-c", ask, str(REPO_ROOT)],
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                 "PYTHONPATH": os.pathsep.join(filter(None, sys.path))},
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        assert done.stdout.strip() == answer, done.stderr


def test_refusal_says_when_the_start_is_hidden(place, monkeypatch, capsys):
    """Another sandbox can block the look at the processes above."""
    place(session=True, above="")
    assert dc.refusal_message() == dc.REFUSAL_MESSAGE

    def blocked():
        raise PermissionError("ps")
    monkeypatch.setattr(dc, "_started_by", blocked)
    with pytest.raises(SystemExit):
        _apply("--no-sandbox")
    assert "your own terminal instead" in " ".join(capsys.readouterr().err.split())


class TestWorkers:
    """A worker program has the choice of the program that started it."""

    FIELDS = ("profile", "disabled", "exploits_bare", "audit", "audit_verbose",
              "audit_budget", "floor", "readable_paths", "tool_paths")

    def _choice(self):
        return {name: getattr(state, f"_cli_sandbox_{name}") for name in self.FIELDS}

    @pytest.fixture(autouse=True)
    def _fresh(self, monkeypatch):
        self.start = dict.fromkeys(self.FIELDS) | dict.fromkeys(
            ("disabled", "exploits_bare", "audit", "audit_verbose"), False)
        self.reset = lambda: [monkeypatch.setattr(state, f"_cli_sandbox_{name}", value)
                              for name, value in self.start.items()]
        self.reset()

    @pytest.mark.parametrize("session", [False, True])
    @pytest.mark.parametrize("flags", [
        [], ["--no-sandbox"], ["--no-sandbox", "--no-sandbox-for-exploits"],
        ["--sandbox", "full"], ["--sandbox", "network-only"],
        ["--audit", "--audit-verbose", "--audit-budget", "7"], ["--sandbox-floor", "none"],
        ["--sandbox-readable-path", "/usr", "--sandbox-tool-path", "/usr/bin"]])
    def test_same_choice_as_the_parent(self, place, monkeypatch, session, flags):
        place(session=session, above=f"{SUPERVISOR} --without-sandbox --metadata m -- x")
        _apply(*flags)
        parent, options = self._choice(), options_for_workers()
        self.reset()
        _apply(*options)
        # --no-sandbox and --sandbox none are one choice.
        assert self._choice() == parent
        # Without options a worker keeps the sandbox, whatever the session says.
        self.reset()
        monkeypatch.setenv("RAPTOR_PARENT_WATCHDOG", "1")
        _apply()
        assert self._choice() == self.start


class TestBesideKeys:
    """A models config does not overrule the user's own choice."""

    def _run(self, **kwargs):
        from core.sandbox import run
        return run(["/bin/sh", "-c", 'cat "$1"', "sh", str(self.config)],
                   capture_output=True, text=True, **kwargs)

    @pytest.fixture(autouse=True)
    def _config(self, monkeypatch, tmp_path):
        folder = tmp_path / "config"
        folder.mkdir(mode=0o700)
        self.config = folder / "models.json"
        self.config.write_text('{"models": []}')
        self.config.chmod(0o600)
        monkeypatch.setenv("RAPTOR_CONFIG", str(self.config))
        monkeypatch.setattr(dc, "_in_agent_session", lambda: False)

    @pytest.mark.fresh_process
    def test_user_choice_runs_and_is_recorded(self):
        from core.sandbox import set_cli_profile
        set_cli_profile("none")
        result = self._run()
        assert result.stdout == '{"models": []}', result.stderr
        assert result.sandbox_info["disable_consent"] == "user"

    @pytest.mark.fresh_process
    @pytest.mark.skipif(sys.platform != "linux", reason="this key check exists on Linux only")
    def test_disabled_keyword_alone_is_still_refused(self):
        from core.sandbox.errors import LiveKeyModeRefused
        with pytest.raises(LiveKeyModeRefused):
            self._run(disabled=True)

    @pytest.mark.fresh_process
    @pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox")
    def test_exploit_launch_cannot_read_the_config(self, tmp_path):
        from core.sandbox import keeps_exploits_contained, run_untrusted, set_cli_profile
        set_cli_profile("none")
        work = tmp_path / "work"
        work.mkdir()
        try:
            result = run_untrusted(
                ["/bin/sh", "-c", 'cat "$1" && echo READ', "sh", str(self.config)],
                output=str(work), keep_limits=keeps_exploits_contained(),
                capture_output=True, text=True)
        except SandboxSetupError:
            return  # This machine cannot contain it, so it did not start.
        assert "READ" not in result.stdout
        assert "models" not in result.stdout
