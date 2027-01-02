"""``raptor.py scan`` on computers that are not like the developer's own.

Only the ``semgrep`` program is replaced. Each test looks for the finding in
the result, because a scan that lost everything can also end quietly.
"""

import shutil
import subprocess
import sys

import pytest

from core.run.tests.test_scanner_failures_end_to_end import _REPO, lab  # noqa: F401 -- fixture

pytestmark = pytest.mark.wall_budget(60)  # A whole real scan takes seconds, and more on a busy runner.


def _scan(lab, *options, expected=0):  # noqa: F811
    code, _out, err = lab.run("scan", "--policy_groups", "secrets", *options)
    assert code == expected, err[-3000:]
    results = [row for run in lab.json("combined.sarif")["runs"] for row in run["results"]]
    return {row["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for row in results}, err


def test_a_scan_without_network_names_the_missing_rule_packs(lab):  # noqa: F811
    lab.install("found", None)
    lab.env.update(HTTPS_PROXY="http://127.0.0.1:9", HTTP_PROXY="http://127.0.0.1:9")

    files, err = _scan(lab, expected=4)

    assert files == {"app.py"}  # from the rules that RAPTOR brings along
    metrics = lab.json("scan_metrics.json")
    assert metrics["execution_status"] == "partial"
    assert "semgrep_security_audit" in metrics["dropped_registry_packs"]
    for pack in metrics["dropped_registry_packs"]:
        assert pack in err.split("registry pack(s) dropped")[1]
        assert pack in lab.record["extra"]["missing_coverage"]


def test_semgrep_from_pipx_in_the_home_folder_finds_something(lab):  # noqa: F811
    """The program needs the other files of its environment, also in the sandbox."""
    lab.install("found", None)
    environment = lab.home / ".local/share/pipx/venvs/semgrep"
    for folder in (environment / "bin", environment / "lib", lab.home / ".local/bin"):
        folder.mkdir(parents=True, mode=0o755)
    (lab.folder / "semgrep-dist/semgrep").rename(environment / "lib/core")
    program = environment / "bin/semgrep"
    program.write_text('#!/bin/sh\nexec "$(dirname "$(readlink -f "$0")")/../lib/core" "$@"\n')
    program.chmod(0o755)
    (lab.bin / "semgrep").unlink()
    (lab.home / ".local/bin/semgrep").symlink_to(program)
    lab.env["PATH"] = f"{lab.home}/.local/bin:{lab.env['PATH']}"

    files, _err = _scan(lab)

    assert files == {"app.py"}
    assert lab.json("scan_metrics.json")["semgrep_failed_packs"] == []


@pytest.mark.parametrize("claude", [None, "not logged in"])
def test_the_launcher_scans_without_a_claude_session(lab, claude):  # noqa: F811
    """Without the program, and with one that RAPTOR_NO_CLAUDE leaves alone."""
    lab.install("found", None)
    if claude:
        (lab.bin / "claude").write_text('#!/bin/sh\ntouch "$HOME/claude-was-started"\nexit 1\n')
        (lab.bin / "claude").chmod(0o755)
        lab.env["RAPTOR_NO_CLAUDE"] = "1"
    done = subprocess.run(
        [str(_REPO / "bin/raptor"), "scan", "--repo", "../target", "--out", str(lab.out), "--policy_groups", "secrets"],
        env=lab.env, cwd=lab.home, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, (done.stdout + done.stderr)[-3000:]
    assert lab.json("scan_metrics.json")["total_findings"] == 1
    assert not (lab.home / "claude-was-started").exists()


def test_a_scan_without_user_namespaces_finds_something_and_says_what_is_weaker(lab):  # noqa: F811
    """Like a container in which no user namespace can be made."""
    without = ["bwrap", "--unshare-user", "--disable-userns", "--bind", "/", "/", "--dev-bind", "/dev", "/dev",
               "--proc", "/proc"]
    if not shutil.which("bwrap") or subprocess.run([*without, "true"], capture_output=True, timeout=30).returncode:
        pytest.skip("bwrap cannot take user namespaces away here")
    lab.install("found", None)
    done = subprocess.run(
        [*without, sys.executable, str(_REPO / "raptor.py"), "scan", "--repo", str(lab.target), "--out", str(lab.out),
         "--policy_groups", "secrets"],
        env=lab.env, cwd=lab.home, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, (done.stdout + done.stderr)[-3000:]
    metrics = lab.json("scan_metrics.json")
    assert metrics["total_findings"] == 1
    assert metrics["semgrep_failed_packs"] == []
    assert "without namespace isolation" in done.stderr
