"""One project or tool that cannot be used is a named gap, not the end."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from core.sandbox import context
from core.sandbox.errors import PathDivergenceRefused, SandboxSetupError
from packages.sca import resolvers
from packages.sca.resolvers import _cache, _safe_io, cargo, gomod


@pytest.fixture
def home_tool(monkeypatch, tmp_path):
    """A ``go`` below the home folder, first in PATH."""
    tool = tmp_path / "home" / "bin" / "go"
    tool.parent.mkdir(parents=True)
    tool.write_text("#!/bin/sh\necho from-home\n")
    tool.chmod(0o755)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PATH", f"{tool.parent}:/usr/bin:/bin")
    return tool


@pytest.mark.parametrize("error", [
    PathDivergenceRefused("elsewhere"), SandboxSetupError("no exec", "", "X")])
def test_hidden_tool_is_a_failure_with_the_remedy(
    monkeypatch, tmp_path, home_tool, error,
):
    def refuse(*_args, **_kwargs):
        raise error
    monkeypatch.setattr(context, "run_untrusted", refuse)
    done = resolvers._run(["go", "list"], cwd=tmp_path, output=tmp_path,
                          timeout=5, proxy_hosts=())
    assert done.returncode == 127
    assert done.stderr.startswith(
        "go is below a home folder; name that folder with --sandbox-tool-path")


def test_isolation_that_did_not_engage_still_ends_the_run(monkeypatch, tmp_path):
    def refuse(*_args, **_kwargs):
        raise SandboxSetupError("no namespace", "", "M")
    monkeypatch.setattr(context, "run_untrusted", refuse)
    with pytest.raises(SandboxSetupError, match="no namespace"):
        resolvers._run(["true"], cwd=tmp_path, output=tmp_path, timeout=5,
                       proxy_hosts=())


def test_settings_do_not_hide_a_home_tool_from_the_sandbox(
    monkeypatch, tmp_path, home_tool,
):
    """``env`` is the first word then: a bare name behind it would start
    another ``go`` without a word."""
    seen = []

    def run(cmd, **_kwargs):
        seen.append(cmd)
        return resolvers.subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(context, "run_untrusted", run)
    resolvers._run(["go", "list"], cwd=tmp_path, output=tmp_path, timeout=5,
                   proxy_hosts=(), settings={"GOWORK": "off"})
    assert seen == [["env", "GOWORK=off", str(home_tool), "list"]]


def test_a_project_that_fails_keeps_the_others(tmp_path):
    class Resolver:
        ecosystem = "Cargo"

        def dry_run(self, project_dir, *, timeout):
            if project_dir.name == "bad":
                raise FileExistsError("in the way")
            return resolvers.ResolverResult(
                ecosystem="Cargo", success=True, available=True)
    bad, good = resolvers.dry_run_batch(
        Resolver(), [tmp_path / "bad", tmp_path / "good"])
    assert (bad.success, good.success) == (False, True)
    assert "in the way" in bad.error


def test_copied_manifests_have_a_total_size_limit(monkeypatch, tmp_path):
    for name in "abc":
        (tmp_path / name).mkdir()
        (tmp_path / name / "go.mod").write_text("x" * 40)
    monkeypatch.setattr(_safe_io, "_MAX_TOTAL_BYTES", 100)
    assert _safe_io.find_manifests(tmp_path, "go.mod") == ("a/go.mod", "b/go.mod")


def test_folder_name_that_is_not_utf8_is_hashed(tmp_path):
    (tmp_path / "go.mod").write_text("module a\n")
    folder = os.path.join(os.fsencode(tmp_path), b"\xff")
    os.mkdir(folder)
    Path(os.fsdecode(folder), "go.mod").write_text("module b\n")
    assert _cache.manifest_hash(gomod.GoResolver(), tmp_path)
