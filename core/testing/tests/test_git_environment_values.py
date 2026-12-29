"""Check Git environment overrides and configuration drift on private values."""

from __future__ import annotations

from core.testing import git_hermeticity as gh


def test_pin_sets_config_pins_and_strips_ambient():
    env = {
        "PATH": "/usr/bin",
        "GIT_CONFIG_GLOBAL": "/home/op/.gitconfig",
        "GIT_AUTHOR_NAME": "Operator",
        "GIT_DIR": "/somewhere/.git",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "user.name",
        "GIT_CONFIG_VALUE_0": "Operator",
        "GIT_TEMPLATE_DIR": "/somewhere/templates",
        "GIT_EXEC_PATH": "/somewhere/git-core",
    }
    saved = gh.pin_git_env(env)
    assert env["GIT_CONFIG_GLOBAL"] == "/dev/null"
    assert env["GIT_CONFIG_SYSTEM"] == "/dev/null"
    for gone in ("GIT_AUTHOR_NAME", "GIT_DIR", "GIT_CONFIG_COUNT",
                 "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0",
                 "GIT_TEMPLATE_DIR", "GIT_EXEC_PATH"):
        assert gone not in env
    assert env["PATH"] == "/usr/bin"  # untouched
    # displaced originals captured (None = was unset)
    assert saved["GIT_CONFIG_GLOBAL"] == "/home/op/.gitconfig"
    assert saved["GIT_CONFIG_SYSTEM"] is None
    assert saved["GIT_AUTHOR_NAME"] == "Operator"


def test_pin_strips_git_config_redirect():
    # Scope-less `git config <key> <value>` writes to an exported
    # $GIT_CONFIG (bypassing both the /dev/null pins and the repo
    # config fingerprint), so the pin must strip it like the other
    # redirection variables.
    env = {"GIT_CONFIG": "/home/op/.gitconfig"}
    saved = gh.pin_git_env(env)
    assert "GIT_CONFIG" not in env
    assert saved["GIT_CONFIG"] == "/home/op/.gitconfig"
    gh.restore_git_env(saved, env)
    assert env["GIT_CONFIG"] == "/home/op/.gitconfig"


def test_pin_restore_round_trips_exactly():
    original = {
        "PATH": "/usr/bin",
        "GIT_CONFIG_GLOBAL": "/home/op/.gitconfig",
        "GIT_COMMITTER_EMAIL": "op@example.invalid",
    }
    env = dict(original)
    saved = gh.pin_git_env(env)
    gh.restore_git_env(saved, env)
    assert env == original


def test_restore_removes_pins_that_were_unset():
    env: dict[str, str] = {"PATH": "/usr/bin"}
    saved = gh.pin_git_env(env)
    assert env["GIT_CONFIG_GLOBAL"] == "/dev/null"
    gh.restore_git_env(saved, env)
    assert "GIT_CONFIG_GLOBAL" not in env
    assert "GIT_CONFIG_SYSTEM" not in env
    assert env == {"PATH": "/usr/bin"}


def test_describe_drift_no_change_is_empty():
    fp = {"/x/.git/config": "ab" * 32}
    assert gh.describe_drift(fp, dict(fp)) == []


def test_describe_drift_marks_absent_files():
    before = {"/x/.git/config": None}
    after = {"/x/.git/config": "ab" * 32}
    (line,) = gh.describe_drift(before, after)
    assert "absent" in line and "abababab" in line
