"""Options for git commands that read or write the files of a target repository.

A repository can name programs in its own settings: hooks, a file monitor,
filters and helpers for a remote. ``safe_git_readonly_command`` turns off those
with a fixed name and every remote, and it refuses commands that would start a
hook. Writing the files needs such commands. The names of filters and of hooks
in the settings are chosen by the repository, so they are looked up first and
switched off one by one. The lookup only reads settings and starts no program.

Commands that compare the files with the index also look into nested
repositories, which have settings of their own. ``stash_command`` therefore
works on a copy of the index without them.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path

from core.git.clone import safe_git_readonly_command
from core.sandbox._capture import capture_truncated
from core.security.log_sanitisation import sanitise_for_terminal

__all__ = ["GitSettingsError", "failure_text", "files_only_git_command", "stash_command",
           "worktree_git_command"]

_Run = Callable[..., subprocess.CompletedProcess]


class GitSettingsError(OSError):
    """The repository cannot be used without starting its programs."""


def worktree_git_command(run: _Run) -> Callable[..., list[str]]:
    """Return a builder of git commands that start no program of the repository.

    *run* starts a git command in the folder of the later commands, with their
    sandbox. Settings can depend on the folder, so every worktree needs a
    builder of its own. Files are read and written as they are: content behind
    a filter such as git-lfs stays in its stored form.
    """
    overrides = ["-c", "submodule.recurse=false"]
    for section, name in _programs(run):
        switches = ("enabled=false",) if section == "hook" else (
            "clean=", "smudge=", "process=", "required=false")
        for switch in switches:
            overrides += ["-c", f"{section}.{name}.{switch}"]
    return lambda *arguments: safe_git_readonly_command(
        *overrides, *arguments, hooks_checked=True)


def files_only_git_command(*arguments: str) -> list[str]:
    """A git command for the files in the current folder, without a repository.

    git reads no settings of the repository, so there are no programs in them
    to switch off. For ``apply``, which needs none of the git data.
    """
    return safe_git_readonly_command("--git-dir=/dev/null", *arguments, hooks_checked=True)


def _programs(run: _Run) -> list[tuple[str, str]]:
    """The filters and hooks in the settings, as section and name."""
    unreadable = GitSettingsError(
        "a filter or hook in the git settings has a name that is not plain text, rename it")
    try:
        # git compares no more than the start: a pattern for the whole name
        # misses names that are not valid text.
        listed = run(safe_git_readonly_command(
            "config", "--null", "--name-only", "--get-regexp", r"^(filter|hook)\.",
            hooks_checked=True))
    except UnicodeDecodeError:
        raise unreadable from None
    _check_complete(
        listed, "the list of filters and hooks in the repository's git settings",
        "remove those that are not needed from the git config")
    if listed.returncode == 1:  # No such setting.
        return []
    _check(listed, "cannot read the repository's git settings")
    found = set()
    for key in listed.stdout.split("\0"):
        section, _, rest = key.partition(".")
        name, dot, _ = rest.rpartition(".")
        if not dot:  # A setting of the section itself.
            continue
        if not name.isprintable() or "\ufffd" in name:
            raise unreadable
        # git splits an option at the first "=".
        if "=" in name:
            raise GitSettingsError(
                f'the name of the {section} "{sanitise_for_terminal(name, max_len=100)}" '
                'in the git settings contains "=", rename it')
        found.add((section, name))
    return sorted(found)


def stash_command(
    run: _Run, git: Callable[..., list[str]], index: Path, copy: Path,
) -> list[str]:
    """The command that records the current files as a commit.

    It uses *copy* of the repository's *index*, without nested repositories.
    *run* also takes the text for the command's input.
    """
    if index.exists():
        # git compares the time of the index with those of the files to find
        # changes made in the same second, so the copy keeps it.
        _check(run(["cp", "-p", "--", str(index), str(copy)]), "cannot copy the git index")

    def with_copy(*arguments: str) -> list[str]:
        # A split index would put its shared part into the repository.
        return ["env", f"GIT_INDEX_FILE={copy}",
                *git("-c", "core.splitIndex=false", *arguments)]

    listed = run(with_copy("-c", "core.quotePath=true", "ls-files", "--stage"))
    _check_complete(
        listed, "the list of files in the git index",
        "use a checkout with fewer files")
    _check(listed, "cannot read the git index")
    nested = [line.partition("\t")[2] for line in listed.stdout.split("\n")
              if line.startswith("160000 ")]
    if nested:
        # git reads the names back as it quoted them.
        removed = "".join(f"{path}\n" for path in nested)
        _check(run(with_copy("update-index", "--force-remove", "--stdin"), removed),
               "cannot leave nested repositories out of the git index")
    return with_copy("stash", "create")


def failure_text(error: Exception) -> str:
    """One line for a git command that could not start or did not end."""
    if isinstance(error, subprocess.TimeoutExpired):
        return f"git did not finish within {error.timeout:g} seconds"
    return sanitise_for_terminal(str(error), max_len=300)


def _check(done: subprocess.CompletedProcess, problem: str) -> None:
    if done.returncode != 0:
        detail = sanitise_for_terminal((done.stderr or "").strip(), max_len=300)
        raise GitSettingsError(f"{problem}: {detail}")


def _check_complete(done: subprocess.CompletedProcess, what: str, advice: str) -> None:
    """Refuse a list of which the sandbox kept only the start."""
    if capture_truncated(done)[0]:
        raise GitSettingsError(f"{what} is too long to read in full, {advice}")
