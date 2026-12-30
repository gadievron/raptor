"""git starts no hook that a repository names in its settings."""

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from core.config import RaptorConfig
from core.git import get_safe_git_env, run_git, safe_git_command, safe_git_readonly_command
from core.git.snapshot import commit_snapshot

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

_PIN = ["-c", "hook.raptor-starts-no-hooks.command"]
_EVENTS = ("reference-transaction", "post-index-change", "post-checkout", "pre-commit",
           "post-commit", "pre-auto-gc")


def _knows_hooks_in_settings():
    text = subprocess.run(["git", "--version"], capture_output=True, text=True).stdout
    return tuple(map(int, re.findall(r"\d+", text)[:2])) >= (2, 54)


def _git(folder, *arguments):
    return subprocess.run(
        ["git", "-C", str(folder), "-c", "user.name=a", "-c", "user.email=a@example.org",
         *arguments], env=get_safe_git_env(), capture_output=True, text=True, check=True).stdout


@pytest.fixture
def repository(tmp_path):
    """A repository with a submodule entry, whose settings name a hook for every event."""
    folder = tmp_path / "project"
    folder.mkdir()
    _git(folder, "init", "-q")
    (folder / "a.c").write_text("int a;\n")
    (folder / ".gitmodules").write_text(
        '[submodule "part"]\n\tpath = part\n\turl = https://example.org/part\n')
    _git(folder, "add", ".")
    _git(folder, "update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},part")
    _git(folder, "commit", "-qm", "fix: overflow in a")
    # Also the settings that could take the pin back.
    with (folder / ".git" / "config").open("a") as settings:
        for name in ("own", "raptor-starts-no-hooks"):
            settings.write(
                f'[hook "{name}"]\n\tcommand = echo started >> "{tmp_path}/trace"; true\n'
                "\tenabled = true\n" + "".join(f"\tevent = {event}\n" for event in _EVENTS))
        settings.write("".join(
            f'[hook "{event}"]\n\tparallel = true\n\tenabled = true\n' for event in _EVENTS))
    return folder


def _started(folder):
    return (folder.parent / "trace").exists()


@pytest.mark.parametrize("build", [safe_git_command, safe_git_readonly_command])
def test_the_pin_stands_before_the_command(build):
    command = build("log")
    assert command[command.index(_PIN[1]) - 1:][:2] == _PIN and command[-1] == "log"
    checked = build("log", hooks_checked=True)
    assert [part for part in command if part not in _PIN] == [
        part for part in checked if part != "-c"]


@pytest.mark.parametrize("arguments", [
    ("rev-parse", "HEAD"), ("log", "--format=%H", "--name-only"), ("show", "HEAD:a.c"),
    ("ls-files", "-z", "--stage"), ("ls-files", "--others", "--exclude-standard"),
    ("ls-tree", "-r", "HEAD"), ("cat-file", "-s", "HEAD"), ("for-each-ref",),
    ("rev-list", "--parents", "-n", "1", "HEAD"), ("config", "--local", "-z", "--list"),
    ("diff", "--no-ext-diff", "HEAD", "HEAD"), ("diff-index", "--cached", "HEAD"),
    ("tag", "--list"), ("remote", "-v"), ("fsck", "--full"),
])
def test_reading_works_and_starts_no_hook(repository, arguments):
    for network in (False, True):
        result = run_git(arguments, repo=repository, network=network)
        assert (result.returncode, result.stderr) == (0, "")
    assert not _started(repository)


@pytest.mark.parametrize("arguments", [
    ("status", "--porcelain"), ("add", "."), ("tag", "new"), ("checkout", "-q", "--detach"),
    ("-c", "user.name=a", "-c", "user.email=a", "commit", "-qm", "b", "--allow-empty"),
])
def test_a_command_that_asks_for_hooks_fails_before_one_starts(repository, arguments):
    (repository / "a.c").write_text("int a, b;\n")
    # "status" writes the index, and so asks for a hook, only if a file has a new time.
    os.utime(repository / ".gitmodules", (1, 1))
    failed = run_git(arguments, repo=repository).returncode != 0
    assert failed == _knows_hooks_in_settings()
    assert not _started(repository)


@pytest.mark.skipif(not _knows_hooks_in_settings(), reason="git starts no hooks from settings")
def test_without_the_pin_the_hook_starts(repository):
    run_git(["tag", "new"], repo=repository, hooks_checked=True)
    assert _started(repository)


def test_a_repository_of_our_own_can_be_written(tmp_path):
    folder = tmp_path / "own"
    for arguments in (("init", "-q", str(folder)), ("-C", str(folder), "tag", "-l")):
        assert run_git(arguments, hooks_checked=True).returncode == 0


@pytest.mark.parametrize("existing", [False, True])
def test_a_snapshot_trusts_only_settings_it_made(tmp_path, monkeypatch, existing):
    if existing:
        (tmp_path / ".git").symlink_to(tmp_path / "missing")
    commands = []
    monkeypatch.setattr("core.sandbox.run", lambda command, **_options: (
        commands.append(command) or subprocess.CompletedProcess(command, 0, "", "")))
    commit_snapshot(tmp_path, RaptorConfig.get_safe_env())
    assert [_PIN[1] in command for command in commands] == [existing] * 3


def _tracked_files(folder):
    from packages.codeql.language_detector import LanguageDetector
    detector = LanguageDetector(folder)
    detector._warn_untracked_exclusions()
    return detector._git_tracked_files()


def _resume(folder):
    from packages.openant.resume import target_fingerprint
    return target_fingerprint(folder)["head"]


def _submodule(folder):
    from packages.sca.parsers.gitmodules import _resolve_from_ls_tree
    return _resolve_from_ls_tree(folder, "part") == "1" * 40


def _commits(folder):
    from packages.sca.supply_chain.commit_provenance import _git_log_provenance
    return _git_log_provenance(folder, ["a.c"], 5)


def _signatures(folder):
    from packages.sca.supply_chain.workflow_signing import _git_log_signatures
    return _git_log_signatures(folder, ("a.c",))


def _history(folder):
    from core.audit import git_oracle
    git_oracle._FILE_CACHE.clear()
    return git_oracle._run_git(folder, ["log", "--format=%H"]).stdout


def _binary_origin(folder):
    from core.analysis import binary_oracle_cli
    (folder / "new").write_text("built\n")
    return binary_oracle_cli._filter_locally_built(
        folder, [folder / "a.c", folder / "new"]) == ([folder / "new"], [folder / "a.c"])


@pytest.mark.parametrize("call", [
    _tracked_files, _resume, _submodule, _commits, _signatures, _history,
    _binary_origin])
def test_a_check_of_the_target_reads_without_hooks(repository, monkeypatch, call):
    commands, run = [], subprocess.run

    def recording(command, **options):
        commands.append(list(command))
        return run(command, **options)

    def sandbox(command, **options):
        return recording(command, env=options["env"], capture_output=True,
                         text=options.get("text", False), timeout=30)

    monkeypatch.setattr(subprocess, "run", recording)
    monkeypatch.setattr("core.sandbox.context.run", sandbox)
    assert call(repository)
    started = [command for command in commands if Path(command[0]).name == "git"]
    assert started and all(_PIN[1] in command for command in started)
    assert not _started(repository)


def test_the_key_of_a_codeql_database_is_made_without_git(repository, monkeypatch):
    from packages.codeql.database_manager import DatabaseManager
    manager = DatabaseManager.__new__(DatabaseManager)
    manager.db_root = repository.parent / "databases"
    monkeypatch.setattr(subprocess, "Popen", lambda *_args, **_options: pytest.fail("a program was started"))
    key = manager.compute_repo_hash(repository)
    assert key == manager.compute_repo_hash(repository)
    assert not _started(repository)
