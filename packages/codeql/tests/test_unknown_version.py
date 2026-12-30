"""A CodeQL CLI that does not tell its version is not treated as an old one.

The stand-in CLI behaves like the real one for the three calls used here. The
Java project's own build only writes a marker file.
"""

import stat
import subprocess
import sys
from unittest.mock import MagicMock

import pytest

from core.run import toolprobe
from packages.codeql import version_probe
from packages.codeql.agent import CodeQLAgent
from packages.codeql.database_manager import DatabaseManager, DatabaseResult

STAND_IN = '''#!{python}
import pathlib, sys, time
args = sys.argv[1:]
with open({log!r}, "a") as log:
    log.write(" ".join(args) + "\\n")
if args == ["version"]:
    time.sleep({delay})
    print("CodeQL command-line toolchain release {version}.")
elif "--build-mode=none" in args and {old}:
    print("Unknown option: '--build-mode=none'", file=sys.stderr)
    sys.exit(2)
elif any(a.startswith("--source-root=") and not pathlib.Path(a.partition("=")[2]).is_dir() for a in args):
    print("A fatal error occurred: Invalid source root", file=sys.stderr)
    sys.exit(2)
'''


@pytest.fixture
def cli(tmp_path, monkeypatch):
    log = tmp_path / "calls"

    def make(delay=0, old=False, limit=60.0):
        path = tmp_path / "codeql"
        path.write_text(STAND_IN.format(
            python=sys.executable, log=str(log), delay=delay, old=old,
            version="2.14.0" if old else "2.23.8"))
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        monkeypatch.setattr(toolprobe, "PATIENT_TIMEOUT_S", limit)
        # The stand-in writes its log beside itself, which the real sandbox refuses.
        monkeypatch.setattr(version_probe, "_run_in_sandbox", lambda _cli, command, *, timeout, **_:
                            subprocess.run(command, cwd=tmp_path, timeout=timeout, check=False,
                                           capture_output=True, text=True))
        manager = DatabaseManager.__new__(DatabaseManager)
        manager.codeql_cli = str(path)
        return manager, log

    toolprobe._reset_probe_cache()
    yield make
    toolprobe._reset_probe_cache()


# The answer has to come later than the ordinary limit of ten seconds.
@pytest.mark.wall_budget(45.0)
def test_a_slow_answer_is_waited_for_and_asked_once(cli):
    manager, log = cli(delay=15)
    assert [manager.supports_buildless(language) for language in ("cpp", "java", "csharp")] == [
        (True, "2.23.8")] * 3
    assert log.read_text().splitlines() == ["version"]


def test_no_answer_keeps_the_build_free_mode(cli):
    manager, log = cli(delay=600, limit=3.0)
    for language in ("java", "cpp"):
        assert manager.supports_buildless(language) == (True, version_probe.NO_ANSWER)
    *versions, question = log.read_text().splitlines()
    # Two attempts and one other question, for all languages together.
    assert versions == ["version"] * 2
    assert "--source-root=none" in question and "--build-mode=none" in question


def test_no_version_but_a_clear_refusal_is_a_verified_old_cli(cli):
    manager, _ = cli(delay=600, old=True, limit=3.0)
    supported, detail = manager.supports_buildless("java")
    assert not supported and "--build-mode=none" in detail


def test_a_verified_old_version_stays_as_before(cli):
    manager, log = cli(old=True)
    supported, detail = manager.supports_buildless("java")
    assert not supported and "CodeQL 2.14.0 < 2.16.4" in detail
    assert log.read_text().splitlines() == ["version"]


@pytest.mark.parametrize("stderr,code,refused", [
    ("Unknown option: '--build-mode=none'\n", 2, True),
    ("Unknown option: '--build-mode'\n", 2, True),
    ("Unknown option: '--other'\n", 2, False),
    ("A fatal error occurred: Unknown option: '--build-mode=none'\n", 2, False),
    ("Unknown option: '--build-mode=none'\n", 1, False),
])
def test_only_an_exact_refusal_counts(stderr, code, refused):
    info = toolprobe.ToolInfo(name="codeql", path="codeql", stderr=stderr, returncode=code)
    assert version_probe._refuses(info, "--build-mode=none") is refused


@pytest.mark.parametrize("detail,supported", [
    (version_probe.NO_ANSWER, True), ("CodeQL 2.15.5 < 2.16", False)])
def test_the_report_says_why_a_language_is_missing(tmp_path, detail, supported):
    (tmp_path / "a.c").write_text("int main(void) { return 0; }\n")
    agent = CodeQLAgent.__new__(CodeQLAgent)
    agent.repo_path, agent.out_dir, agent.start_time = tmp_path, tmp_path, 0.0
    agent.language_detector = agent.build_detector = agent.query_runner = MagicMock()
    agent.database_manager = MagicMock()
    agent.database_manager.supports_buildless.return_value = (supported, detail)
    agent.database_manager.create_databases_parallel.side_effect = lambda _repo, languages, **_kw: {
        language: DatabaseResult(success=False, language=language, database_path=None, metadata=None,
                                 errors=["exit code 2\nmore"], duration_seconds=0.0, cached=False)
        for language in languages}
    result = agent.run_autonomous_analysis(languages=["cpp"])
    report = result.to_dict()
    assert report["execution_status"] == "error"
    assert report["lost_languages"] == ["cpp"]
    assert report["lost_language_reasons"]["cpp"].startswith(detail)
    assert report["missing_coverage"].startswith(f"No results for: cpp ({detail}")
    assert "\n" not in report["missing_coverage"]
    if supported:
        assert "--traced-build" not in " ".join(result.errors)


@pytest.mark.parametrize("info,words", [
    ({"returncode": 0, "stdout": "hello"}, "answered the version check, but the answer was not understood (exit code 0)"),
    ({"returncode": 0}, "not understood (exit code 0)"),
    ({"returncode": 3, "stderr": "broken"}, "not understood (exit code 3)"),
    ({"error": "OSError: no sandbox"}, "could not be started for the version check (OSError: no sandbox)"),
    ({"error": "TimeoutExpired: 60 s"}, "the machine may be busy"),
])
def test_the_reason_for_an_unknown_version_is_the_real_one(tmp_path, monkeypatch, info, words):
    tool = tmp_path / "codeql"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o755)
    monkeypatch.setattr(version_probe, "probe_patiently", lambda *_a, **_k: toolprobe.ToolInfo(
        name="codeql", path=str(tool), **info))
    assert version_probe.read_codeql_version(str(tool)) is None
    reason = version_probe.why_unknown(str(tool))
    assert words in reason
    assert ("busy" in reason) is ("TimeoutExpired" in info.get("error", ""))
