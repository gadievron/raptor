"""git reads and writes a repository's files without starting its programs."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from core.config import RaptorConfig
from core.git.worktree import GitSettingsError, worktree_git_command
from core.sandbox import context
from core.sandbox._capture import record_truncation
from packages.sca import harden, patch_apply

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

PATCH = "--- a/needs.txt\n+++ b/needs.txt\n@@ -1 +1 @@\n-one==2\n+one==3\n"


def _git(folder, *arguments):
    return subprocess.run(
        ["git", "-c", "user.name=a", "-c", "user.email=a@example.org",
         "-c", "protocol.file.allow=always", *arguments],
        cwd=folder, env=RaptorConfig.get_git_env(), capture_output=True, text=True,
        check=True).stdout


def _names_programs(folder, trace):
    """Every kind of program that a repository can name for these commands."""
    program = trace.parent / "program"
    program.write_text(f'#!/bin/sh\necho "$1" >> "{trace}"\n[ "$1" = fetch ] || exec cat\n')
    program.chmod(0o755)
    _git(folder, "config", "core.fsmonitor", f"{program} monitor")
    for key in ("clean", "smudge"):
        _git(folder, "config", f"filter.own.{key}", f"{program} {key}")
    _git(folder, "config", "filter.own.required", "true")
    hooks = Path(_git(folder, "rev-parse", "--absolute-git-dir").strip()) / "hooks"
    hooks.mkdir(exist_ok=True)
    for name in ("post-checkout", "post-index-change", "reference-transaction"):
        (hooks / name).write_text(f'#!/bin/sh\necho {name} >> "{trace}"\n')
        (hooks / name).chmod(0o755)
    with (hooks.parent / "config").open("a") as settings:
        settings.write(f'[hook "named"]\n\tcommand = echo named >> "{trace}"; true\n'
                       "\tevent = post-checkout\n\tevent = post-index-change\n"
                       "\tevent = reference-transaction\n")


@pytest.fixture
def repository(tmp_path):
    """A repository with a submodule, a change, a stash and a second worktree."""
    part, folder = tmp_path / "part", tmp_path / "project"
    for place in (part, folder):
        place.mkdir()
        _git(place, "init", "-q")
        (place / "needs.txt").write_text("one==1\n")
        (place / ".gitattributes").write_text("*.txt filter=own\n")
        _git(place, "add", ".")
        _git(place, "commit", "-qm", "start")
    _git(folder, "submodule", "--quiet", "add", str(part), "part")
    _git(folder, "commit", "-qm", "part")
    (folder / "needs.txt").write_text("one==0\n")
    _git(folder, "stash")
    _git(folder, "worktree", "add", "-q", "--detach", str(tmp_path / "second"))
    (folder / "needs.txt").write_text("one==2\n")
    (folder / "part" / "needs.txt").write_text("one==2\n")
    for place in (folder, folder / "part"):
        _names_programs(place, tmp_path / "trace")
    return folder


@pytest.fixture
def direct(monkeypatch):
    """Run the commands themselves, without the sandbox."""
    def run(command, **options):
        return subprocess.run(
            command, cwd=options["cwd"], input=options.get("input", ""), capture_output=True,
            text=True, timeout=60, env=RaptorConfig.get_git_env(), check=False)
    monkeypatch.setattr("core.sandbox.context.run_untrusted", run)


def _state(folder):
    return [_git(folder, "--no-pager", "-c", "core.hooksPath=/dev/null", *command)
            for command in (("stash", "list"), ("worktree", "list"), ("rev-parse", "HEAD"))]


@pytest.fixture
def trial(tmp_path, direct, monkeypatch, capsys):
    """Try out the patch. Returns the exit code, the patched file, the programs
    of the repository that started, and the messages."""
    def run(folder):
        patch, trace, seen = tmp_path / "patch", tmp_path / "trace", []
        patch.write_text(PATCH)

        def plan(target, **_options):
            seen.append((target / "needs.txt").read_text())
            return []

        monkeypatch.setattr(harden, "plan", plan)
        trace.unlink(missing_ok=True)
        code = harden._run_self_test(
            target=folder, out_dir=tmp_path, patch_path=patch, registries={}, osv=None,
            kev=None, epss=None, offline=True, allow_major=False, pin_only=False,
            ecosystem_allowlist=None, allow_major_without_review=False, allow_degraded=False)
        started = trace.read_text() if trace.exists() else ""
        return code, "".join(seen), started, capsys.readouterr().err
    return run


def test_the_trial_of_a_patch(repository, trial):
    before, index = _state(repository), (repository / ".git" / "index").read_bytes()
    assert trial(repository) == (0, "one==3\n", "", "")
    assert (repository / "needs.txt").read_text() == "one==2\n"
    assert (repository / ".git" / "index").read_bytes() == index
    assert _state(repository) == before


def test_a_nested_repository_without_an_entry_in_gitmodules(repository, tmp_path, trial):
    part = repository / "part"
    (part / ".gitattributes").write_text("*.txt filter=inner\n")
    _git(part, "config", "filter.inner.clean", f"{tmp_path}/program inner")
    _git(repository, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=",
         "-c", "filter.own.clean=", "-c", "filter.own.required=false",
         "rm", "-q", "-f", ".gitmodules")
    assert trial(repository)[:3] == (0, "one==3\n", "")


def _plain_repository(folder, *options):
    folder.mkdir()
    _git(folder, "init", "-q", *options)
    (folder / "needs.txt").write_text("one==1\n")
    _git(folder, "add", ".")
    _git(folder, "commit", "-qm", "start")
    return folder


@pytest.mark.parametrize("name", ["part", "a part", "a\npart", 'a"part\t\u00e9'])
def test_a_nested_repository_with_sha256_and_any_name(tmp_path, trial, name):
    folder = _plain_repository(tmp_path / "project", "--object-format=sha256")
    part = _plain_repository(folder / name, "--object-format=sha256")
    _git(folder, "add", ".")
    _git(folder, "commit", "-qm", "part")
    (part / ".gitattributes").write_text("*.txt filter=own\n")
    for place in (folder, part):
        (place / "needs.txt").write_text("one==2\n")
    _names_programs(part, tmp_path / "trace")
    assert trial(folder) == (0, "one==3\n", "", "")


def test_a_change_in_the_second_of_the_index(tmp_path, trial):
    folder = _plain_repository(tmp_path / "project")
    _git(folder, "config", "core.trustctime", "false")
    source, index = folder / "needs.txt", folder / ".git" / "index"
    moment = (1_600_000_000, 1_600_000_000)
    os.utime(source, moment)
    _git(folder, "update-index", "--refresh")
    os.utime(index, moment)
    source.write_text("one==2\n")
    os.utime(source, moment)
    assert trial(folder)[:2] == (0, "one==3\n")


def test_a_split_index_stays_as_it_is(tmp_path, trial):
    folder = _plain_repository(tmp_path / "project")
    _git(folder, "config", "core.splitIndex", "true")
    _git(folder, "config", "splitIndex.sharedIndexExpire", "now")
    _git(folder, "update-index", "--split-index")
    part = _plain_repository(folder / "part")
    _git(folder, "add", "part")
    _git(folder, "commit", "-qm", "part")
    (folder / "needs.txt").write_text("one==2\n")
    (part / "needs.txt").write_text("one==2\n")

    def shared():
        return {place.name: place.read_bytes()
                for place in (folder / ".git").iterdir() if "index" in place.name}

    before = shared()
    assert len(before) > 1
    assert trial(folder)[:2] == (0, "one==3\n")
    assert shared() == before


def test_a_repository_without_an_index_file(tmp_path, trial):
    folder = _plain_repository(tmp_path / "project")
    (folder / "needs.txt").write_text("one==2\n")
    (folder / ".git" / "index").unlink()
    assert trial(folder)[:2] == (0, "one==3\n")
    assert not (folder / ".git" / "index").exists()


def test_settings_for_the_new_worktree_only(repository, tmp_path, trial):
    settings = repository / ".git" / "own"
    settings.write_text(
        f'[filter "other"]\n\tclean = {tmp_path}/program there\n'
        f"\tsmudge = {tmp_path}/program there\n")
    (repository / ".gitattributes").write_text("*.txt filter=other\n")
    _git(repository, "config", "includeIf.gitdir:**/worktrees/**.path", str(settings))
    _git(repository, "config", "submodule.recurse", "true")
    assert trial(repository)[:3] == (0, "one==3\n", "")


def test_a_missing_object_is_not_fetched(repository, tmp_path, trial):
    for key, value in (("remote.origin.url", str(repository)),
                       ("remote.origin.promisor", "true"),
                       ("remote.origin.uploadpack", f"{tmp_path}/program fetch"),
                       ("core.repositoryformatversion", "1"),
                       ("extensions.partialClone", "origin")):
        _git(repository, "config", key, value)
    name = _git(repository, "rev-parse", "HEAD:.gitattributes").strip()
    (repository / ".git" / "objects" / name[:2] / name[2:]).unlink()
    code, _seen, started, messages = trial(repository)
    assert (code, started) == (6, "")
    assert "--self-test: " in messages


@pytest.mark.parametrize("error, reason", [
    (subprocess.TimeoutExpired(["git", "-c", "a=b"], 30), "did not finish within 30 seconds"),
    (FileNotFoundError("no git"), "no git"),
])
def test_git_that_does_not_run_is_explained(repository, monkeypatch, trial, error, reason):
    def fail(*_command, **_options):
        raise error
    monkeypatch.setattr("core.sandbox.context.run_untrusted", fail)
    code, _seen, _started, messages = trial(repository)
    assert code == 6
    assert reason in messages and "a=b" not in messages


def test_a_patch_is_applied(repository, tmp_path, direct):
    patch = tmp_path / "patch"
    patch.write_text(PATCH)
    before = _state(repository)
    (tmp_path / "trace").unlink(missing_ok=True)
    assert patch_apply.apply_patch_to_target(repository, patch) == 0
    assert not (tmp_path / "trace").exists(), (tmp_path / "trace").read_text()
    assert (repository / "needs.txt").read_text() == "one==3\n"
    assert _state(repository) == before


@pytest.mark.parametrize("text, reason", [
    ('[filter "a=b"]\n\tclean = cat\n', "rename it"),
    ('[filter "\udcff"]\n\tclean = cat\n', "not plain text"),
    ("[filter\n", "cannot read"),
])
def test_unusable_settings_are_explained(repository, tmp_path, direct, capsys, text, reason):
    with (repository / ".git" / "config").open("a", errors="surrogateescape") as settings:
        settings.write(text)
    patch = tmp_path / "patch"
    patch.write_text(PATCH)
    assert patch_apply.apply_patch_to_target(repository, patch) == 5
    assert reason in capsys.readouterr().err
    assert (repository / "needs.txt").read_text() == "one==2\n"


@pytest.mark.parametrize("listed, options", [
    ("filter.a.b.clean\0filter.a.b.smudge\0",
     ["filter.a.b.clean=", "filter.a.b.smudge=", "filter.a.b.process=",
      "filter.a.b.required=false"]),
    ("hook.jobs\0hook.own.command\0hook.own.event\0", ["hook.own.enabled=false"]),
    ("", []),
])
def test_filters_and_hooks_in_the_settings_are_off(listed, options):
    git = worktree_git_command(
        lambda command: subprocess.CompletedProcess(command, 0 if listed else 1, listed, ""))
    command = git("apply")
    assert command[-1] == "apply"
    given = [value for flag, value in zip(command, command[1:], strict=False) if flag == "-c"]
    assert given[given.index("submodule.recurse=false") + 1:] == options


def test_settings_that_cannot_be_read_stop_the_command():
    with pytest.raises(GitSettingsError):
        worktree_git_command(lambda command: subprocess.CompletedProcess(command, 128, "", "x"))


@pytest.mark.parametrize("listing, reason", [
    ("--get-regexp", "filters and hooks in the repository's git settings is too long"),
    ("ls-files", "files in the git index is too long"),
])
def test_a_list_that_is_cut_short_stops_the_trial(
        repository, direct, monkeypatch, trial, listing, reason):
    whole, limit = context.run_untrusted, 40

    def run(command, **options):
        done = whole(command, **options)
        if listing in command and len(done.stdout) > limit:
            done.stdout = done.stdout[:limit]
            record_truncation(done, stdout=True)
        return done

    monkeypatch.setattr(context, "run_untrusted", run)
    code, seen, started, messages = trial(repository)
    assert (code, seen, started) == (6, "", "")
    assert reason in messages
