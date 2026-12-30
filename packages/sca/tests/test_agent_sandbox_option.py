"""``--sandbox``: only the confined child scans the project."""

import json
import subprocess

import pytest

from core.sandbox import SANDBOX_ENGAGE_EXIT_CODE, SandboxSetupError
from packages.sca import agent


@pytest.fixture
def scan(tmp_path, monkeypatch, capsys):
    """Run main() with a stand-in for the sandbox; reading in this process fails."""
    def here(**_options):
        raise AssertionError("the project was read in the launching process")

    monkeypatch.setattr("packages.sca.api.analyse", here)
    monkeypatch.setattr("core.logging.configure_cli_logging", lambda *_: None)

    def start(answer, *options):
        launches = []

        def run(command, **settings):
            launches.append((command, settings))
            if isinstance(answer, BaseException):
                raise answer
            return subprocess.CompletedProcess(command, *answer)

        monkeypatch.setattr("core.sandbox.run", run)
        code = agent.main(["--repo", str(tmp_path / "app"), "--out", str(tmp_path / "out"),
                           *options])
        shown = capsys.readouterr()
        return code, shown.out, shown.err, launches

    return start


_GOOD = (0, 'noise\n{"status": "ok", "vuln_findings": 2}\n', "")


@pytest.mark.wall_budget(120.0)  # A whole dependency scan in the sandbox.
def test_the_choice_applies_to_the_child_and_is_not_handed_to_it(scan, tmp_path):
    sarif = tmp_path / "sarif"
    code, out, err, [(command, settings)] = scan(
        _GOOD, "--sandbox", "strict", "--audit", "--audit-verbose", "--no-cache",
        "--sarif-dirs", str(sarif))
    assert code == 0
    assert command[-3:] == ["--no-cache", "--sarif-dirs", str(sarif)]
    assert not {"--sandbox", "--audit", "--audit-verbose"} & set(command)
    assert (settings["profile"], settings["audit"], settings["audit_verbose"]) == (
        "strict", True, True)
    assert settings["audit_run_dir"] == str(tmp_path / "out")
    assert settings["restrict_reads"] is True
    assert str(sarif) in settings["readable_paths"]
    summary = json.loads(out)
    assert (summary["vuln_findings"], summary["sandbox"]) == (2, "strict")
    assert "does not block all of them" in err


def test_start_and_summary_say_what_is_left_out(scan, monkeypatch):
    monkeypatch.setattr("packages.sca._read_scope.unavailable", lambda _target: ["No login"])
    _, out, err, _ = scan(_GOOD, "--sandbox", "full")
    start, summary = err.split("Scan finished.")
    assert "LLM review and triage are off" in start
    assert "LLM review and triage are off" in summary
    assert "No login" in summary
    assert [note[:10] for note in json.loads(out)["left_out"]] == ["LLM review", "No login"]
    assert json.loads(scan(_GOOD, "--sandbox", "full", "--offline")[1])["left_out"] == ["No login"]


def test_profile_without_file_limits_uses_full(scan):
    _, out, err, [(_, settings)] = scan(_GOOD, "--sandbox", "network-only")
    assert settings["profile"] == json.loads(out)["sandbox"] == "full"
    assert "--sandbox network-only has no file limits" in err


def test_sandbox_that_cannot_start_stops_the_scan(scan):
    code, out, err, launches = scan(SandboxSetupError("no namespaces"), "--sandbox", "full")
    assert (code, out, len(launches)) == (SANDBOX_ENGAGE_EXIT_CODE, "", 1)
    assert "The project was not scanned: the sandbox could not start. no namespaces" in err


@pytest.mark.parametrize(("answer", "error"), [
    ((1, "", "x\nbroken\x1b[2J"), "broken\\x1b[2J"),
    ((-9, "", ""), "exit code -9"),
    ((0, "[1]", ""), "no summary"),
    ((1, '{"status": "error", "error": "bad file"}', ""), "bad file"),
])
def test_failed_child_is_an_error(scan, answer, error):
    code, out, err, _ = scan(answer, "--sandbox", "full")
    assert code == 1
    assert json.loads(out)["status"] == "error"
    assert error in json.loads(out)["error"]
    assert "\x1b" not in err
    assert "The dependency scan failed" in err


def test_messages_of_the_child_are_escaped_and_bounded(scan):
    _, _, err, _ = scan((0, _GOOD[1], "one\n\x1b[2Jtwo\n" + "x" * 50_000), "--sandbox", "full")
    assert "one\n\\x1b[2Jtwo\n" in err
    assert "x" * 19_000 in err
    assert "x" * 20_001 not in err
    assert " chars]" in err


@pytest.mark.parametrize("options", [("--sandbox", "none"), ("--sandbox", "full", "--no-sandbox")])
def test_no_sandbox_says_so(scan, monkeypatch, options):
    monkeypatch.setattr("packages.sca.api.analyse", lambda **_: {"status": "ok"})
    code, _, err, launches = scan(_GOOD, *options, "--audit")
    assert (code, launches) == (0, [])
    assert "runs with all of your rights" in err
    assert "--audit has no effect" in err
