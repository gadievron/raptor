"""A policy file asks for more protection, and nothing else lowers that."""

import argparse
import os
import subprocess
import sys
from pathlib import Path

import pytest

from core.run.sandbox_policy import unsandboxed_optout_active
from core.sandbox import add_cli_args, apply_cli_args, state
from core.sandbox import context, disable_consent, errors, tiers
from core.startup import policy_file

FULL = '[protection]\nminimum_sandbox = "full"\n'
SCRIPT = Path(policy_file.__file__)


@pytest.fixture
def files(tmp_path, monkeypatch):
    """Use these two places in place of the real ones."""
    machine, home = tmp_path / "machine.toml", tmp_path / "home"
    user = home / policy_file.USER_FILE
    user.parent.mkdir(parents=True)
    monkeypatch.setattr(policy_file, "MACHINE_FILE", machine)
    monkeypatch.setenv("HOME", str(home))
    policy_file.current.cache_clear()
    yield machine, user
    policy_file.current.cache_clear()


def _apply(*flags):
    parser = argparse.ArgumentParser()
    add_cli_args(parser)
    apply_cli_args(parser.parse_args(flags), parser=parser)


def test_without_files_nothing_changes(files):
    assert policy_file.current() == policy_file.Policy()
    environment = {"RAPTOR_ALLOW_DEGRADED_UNTRUSTED": "1"}
    assert policy_file.at_start(environment) == ""
    assert environment == {"RAPTOR_ALLOW_DEGRADED_UNTRUSTED": "1"}
    assert policy_file.describe() == []


@pytest.mark.parametrize("which", [0, 1])
def test_either_file_is_enough(files, which):
    files[which].write_text(FULL)
    files[1 - which].write_text("[protection]\nprotect_install = true\n")
    assert policy_file.current() == (str(files[which]), str(files[1 - which]), "")


def test_the_user_cannot_take_back_what_the_machine_asks(files):
    files[0].write_text("[protection]\nprotect_install = true\n")
    files[1].write_text("[protection]\nprotect_install = false\n")
    assert policy_file.current().protect_install == str(files[0])


@pytest.mark.parametrize(("text", "said"), [
    ('[protection]\n\nminimum_sandbx = "full"\n', "line 3: unknown name 'minimum_sandbx'"),
    ('# protect\n[protect]\n', "line 2: unknown name 'protect'"),
    ('[protection]\nminimum_sandbox = "landlock"\n', 'line 2: minimum_sandbox can only be "full"'),
    ("[protection]\nminimum_sandbox = true\n", "line 2: "),
    ('[protection]\nprotect_install = "yes"\n', "line 2: protect_install must be true or false"),
    ("[protection]\nprotect_install = 1\n", "line 2: "),
    ("protection = true\n", "line 1: "),
    ("[protection\n", "line 1"),
    ("x" * 70_000, "larger than 64 KB"),
])
def test_a_mistake_stops_and_names_the_line(files, text, said):
    files[0].write_text(text)
    with pytest.raises(policy_file.PolicyError) as caught:
        policy_file.current()
    assert str(files[0]) in str(caught.value)
    assert said in str(caught.value)


def test_a_pipe_in_its_place_does_not_hang(files):
    os.mkfifo(files[0])
    with pytest.raises(policy_file.PolicyError, match="not an ordinary file"):
        policy_file.current()


@pytest.mark.parametrize("hidden", [True, False])
def test_a_file_that_cannot_be_read(files, monkeypatch, hidden):
    def refused(path):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(policy_file, "_contents", refused)
    monkeypatch.setattr(policy_file, "_hidden_by_a_sandbox", lambda: hidden)
    if hidden:
        assert policy_file.current().full_sandbox == str(files[0])
    else:
        with pytest.raises(policy_file.PolicyError, match="cannot be read"):
            policy_file.current()
    with pytest.raises(policy_file.PolicyError, match="cannot be read"):
        policy_file.read(files[0], must_see=True)


class TestFullSandbox:
    @pytest.fixture(autouse=True)
    def _asked(self, files, monkeypatch):
        files[0].write_text(FULL)
        monkeypatch.setattr(disable_consent, "_in_agent_session", lambda: False)

    @pytest.mark.parametrize("flags", [
        ["--no-sandbox"], ["--sandbox", "none"], ["--sandbox", "network-only"],
        ["--sandbox", "debug"], ["--sandbox", "rr"], ["--sandbox", "target_run"],
        ["--sandbox", "frida"], ["--sandbox", "chromium"], ["--audit"], ["--sandbox-floor", "landlock"], ["--sandbox-floor", "none"]])
    def test_no_option_lowers_it(self, files, capsys, flags):
        with pytest.raises(SystemExit) as stopped:
            _apply(*flags)
        assert stopped.value.code == 2
        assert f'{files[0]} says minimum_sandbox = "full"' in capsys.readouterr().err
        assert not state._cli_sandbox_disabled
        assert state._cli_sandbox_profile is None
        assert state._cli_sandbox_floor is None
        assert not state._cli_sandbox_audit

    @pytest.mark.linux_native  # The simulated Mac has no module for its proxy settings.
    def test_frida_and_the_browser_keep_their_sandbox(self, files, monkeypatch, capsys):
        from core.sandbox import session_choice
        from packages.frida import attach_choice
        from packages.web import scanner
        monkeypatch.setattr(session_choice, "in_session", lambda: False)
        said = f'{files[0]} says minimum_sandbox = "full"'
        assert attach_choice.refused(["--target", "1", "--unsafe-attach"])
        assert said in capsys.readouterr().err
        monkeypatch.setattr(attach_choice, "reads_are_restricted", lambda: False)
        assert attach_choice.direct_start_refused(["--target", "1"])
        assert said in capsys.readouterr().err
        monkeypatch.setattr(sys, "argv", ["scanner.py", "--url", "https://target.invalid", "--browser",
                                          "--allow-unsandboxed-chromium"])
        with pytest.raises(SystemExit) as stopped:
            scanner.main()
        assert stopped.value.code == 2
        assert said in capsys.readouterr().err

    @pytest.mark.parametrize("flags", [
        ["--no-sandbox"], ["--sandbox", "none"], ["--sandbox", "debug"], ["--sandbox", "full", "--audit"]])
    def test_the_dependency_scan_follows_it_too(self, files, tmp_path, capsys, flags):
        from packages.sca import agent
        with pytest.raises(SystemExit) as stopped:
            agent.main(["--repo", str(tmp_path), "--out", str(tmp_path / "out"), "--offline", *flags])
        assert stopped.value.code == 2
        assert f'{files[0]} says minimum_sandbox = "full"' in capsys.readouterr().err

    def test_stricter_options_still_work(self):
        _apply("--sandbox", "strict")
        assert state._cli_sandbox_profile == "strict"

    def test_a_session_without_sandbox_keeps_it_on(self, monkeypatch):
        monkeypatch.setattr(disable_consent, "_in_agent_session", lambda: True)
        monkeypatch.setattr(disable_consent, "_started_by", lambda: (
            "python3 /r/core/security/scratch_supervisor.py --without-sandbox -- x"))
        assert not disable_consent.session_without_sandbox()
        _apply()
        assert not state._cli_sandbox_disabled

    def test_no_variable_or_project_setting_lowers_it(self, files, monkeypatch):
        for name in policy_file.LOWERING_VARIABLES:
            monkeypatch.setenv(name, "1")
        monkeypatch.setattr(state, "_project_sandbox_floor", "landlock")
        assert context.resolve_untrusted_floor() == (
            tiers.untrusted_default_floor(), tiers.FLOOR_SOURCE_DEFAULT)
        monkeypatch.setattr(state, "_cli_sandbox_floor", "landlock")
        assert context._explicit_untrusted_floor() == (None, None)
        assert context._host_consented_floor() is None
        assert not context._degraded_untrusted_waiver()
        assert not unsandboxed_optout_active()
        said = policy_file.at_start(os.environ)
        for name in policy_file.LOWERING_VARIABLES:
            assert name in said
            assert name not in os.environ
        assert str(files[0]) in said

    def test_a_refused_launch_names_the_file(self, files):
        refused = errors.SandboxFloorError(
            "reason", "advice", achievable=tiers.ContainmentTier.LANDLOCK_ONLY,
            floor=tiers.ContainmentTier.MOUNT_NS)
        assert f"A weaker level is refused: {files[0]}" in str(refused)


def test_doctor_names_the_file_and_who_can_change_it(files):
    files[1].write_text(FULL + "protect_install = true\n")
    first, second = policy_file.describe()
    assert first.startswith(f'{files[1]}: minimum_sandbox = "full"')
    assert second.startswith(f"{files[1]}: protect_install = true")
    assert "programs running as you can change this file" in first


@pytest.mark.parametrize(("text", "options", "code", "out", "err"), [
    ("", [], 0, "", ""),
    ("[protection]\nprotect_install = true\n", [], 0, "protect\n", "policy.toml asks for --protect-install"),
    (FULL, ["--no-sandbox"], 1, "", "--no-sandbox refused"),
    ("[protection]\nprotect_install = true\n", ["--no-sandbox"], 1, "", "--no-sandbox refused"),
    ("[protection]\nwrong = 1\n", [], 1, "", "line 2: unknown name 'wrong'"),
])
def test_what_the_launcher_learns(files, text, options, code, out, err):
    files[1].write_text(text)
    ran = subprocess.run([sys.executable, "-I", "-S", "-B", str(SCRIPT), *options],
                         capture_output=True, text=True, timeout=30,
                         env={"HOME": os.environ["HOME"], "PATH": "/usr/bin:/bin"})
    assert (ran.returncode, ran.stdout) == (code, out)
    assert err in ran.stderr
    assert "Traceback" not in ran.stderr
