"""The sandboxed SCA agent gives the same results beside a models config."""

import json
import logging
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from core.sandbox import SandboxSetupError
from core.testing.config_pair import reports_with_and_without_config
from packages.sca import _read_scope
from packages.sca.agent import run_sca_subprocess

_WORKER = r'''
import json, os, sys
from pathlib import Path
from packages.sca.agent import _find_sca_agent, run_sca_subprocess
target, work, probe = map(Path, sys.argv[1:])
work = work / ("beside" if Path(os.environ["RAPTOR_CONFIG"]).exists() else "without")
code, _, errors = run_sca_subprocess(_find_sca_agent(), target, work / "scan",
                                     sandbox_args=["--offline"])
assert code == 0, errors
findings = json.loads((work / "scan/findings.json").read_text())
code, seen, errors = run_sca_subprocess(probe, target, work / "probe")
assert code == 0, errors
print(json.dumps({"findings": sorted(row.get("finding_id") or row["id"] for row in findings),
                  "seen": json.loads(seen.splitlines()[-1])}))
'''

# Marked as an agent the way an override agent is.
_PROBE = r'''
# from packages.sca import SCA_ALLOWED_HOSTS
import json, os
from pathlib import Path
from core.http import HttpError
from core.http.egress_backend import EgressClient, use_parent_proxy
from core.config import RaptorConfig
home, root = Path.home(), Path(os.environ["RAPTOR_DIR"])
def readable(path):
    try:
        os.listdir(path) if path.is_dir() else path.read_bytes()
    except OSError:
        return False
    return True
use_parent_proxy()
try:
    EgressClient(["api.osv.dev"]).get_json("https://api.osv.dev/x", retries=0)
    answer = "reached"
except HttpError as error:
    answer = "launcher's proxy" if "CONNECT-level 5xx" in str(error) else str(error)
print(json.dumps({"network": answer, "readable": [str(path) for path in (
    home, home / ".ssh/id", home / ".gnupg/private-keys-v1.d/key", home / ".gnupg/pubring.kbx",
    home / ".config/raptor/models.json", home / ".config/raptor/sca-proxy-hosts.json",
    home / ".docker/config.json", root, root / "raptor.py", root / "core") if readable(path)]}))
'''


def _git(folder, *command, date="2024-01-01T00:00:00Z"):
    subprocess.run(
        ["git", "-c", "init.defaultBranch=main", *command], cwd=folder, check=True,
        capture_output=True, env={
            "PATH": "/usr/bin:/bin", "HOME": str(folder), "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "dependabot[bot]", "GIT_AUTHOR_EMAIL": "support@github.com",
            "GIT_COMMITTER_NAME": "x", "GIT_COMMITTER_EMAIL": "x@example.invalid",
            "GIT_AUTHOR_DATE": "2020-01-01T00:00:00Z", "GIT_COMMITTER_DATE": date})


@pytest.fixture
def worktree(tmp_path):
    """A linked worktree: its history lies outside the scanned folder."""
    if shutil.which("git") is None:
        pytest.skip("git not installed")
    main = tmp_path / "main"
    main.mkdir()
    (main / "requirements.txt").write_text("flask==0.12\n")
    _git(main, "init")
    _git(main, "add", ".")
    _git(main, "commit", "-m", "x")
    linked = tmp_path / "linked"
    _git(main, "worktree", "add", str(linked))
    return linked


@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane")
def test_agent_results_and_reads_beside_config(tmp_path, worktree):
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    home = tmp_path / "home"
    for name in (".ssh/id", ".gnupg/private-keys-v1.d/key", ".gnupg/pubring.kbx",
                 ".config/raptor/models.json", ".docker/config.json"):
        path = home / name
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_text("{}")
        path.chmod(0o600)
    (home / ".config/raptor/sca-proxy-hosts.json").write_text('{"pip": ["pypi.org"]}')
    (home / ".gnupg").chmod(0o700)
    probe = tmp_path / "probe.py"
    probe.write_text(_PROBE)
    dead = "http://127.0.0.1:9"
    beside, without = reports_with_and_without_config(
        _WORKER, tmp_path, str(worktree), str(tmp_path), str(probe),
        env={"HOME": str(home), "HTTPS_PROXY": dead, "HTTP_PROXY": dead,
             "https_proxy": dead, "http_proxy": dead})
    assert beside == without
    # Found only by reading the history in the main repository.
    assert any("commit_provenance_drift" in name for name in beside["findings"])
    assert beside["seen"] == {"network": "launcher's proxy", "readable": [
        str(home / ".gnupg/pubring.kbx"), str(home / ".config/raptor/sca-proxy-hosts.json"),
        str(_read_scope._CODE_ROOT / "core")]}


def test_launch_names_every_read(tmp_path, monkeypatch):
    calls = []

    def run(command, **options):
        calls.append((command, options))
        return subprocess.CompletedProcess(command, 0, "{}", "")

    monkeypatch.setattr("core.sandbox.run", run)
    monkeypatch.setattr(_read_scope, "home_paths", lambda: ["/named/file"])
    override = tmp_path / "agent.py"
    run_sca_subprocess(override, tmp_path / "app", tmp_path / "out")
    [(command, options)] = calls
    root = _read_scope._CODE_ROOT
    assert command[1:3] == [str(root / "core/code_root.py"), str(override)]
    assert options["restrict_reads"] is True
    assert options["stdin"] is subprocess.DEVNULL
    assert options["readable_paths"] == [str(override), "/named/file"]
    assert options["tool_paths"][:2] == [str(root / "core"), str(root / "packages")]
    assert not {str(root), str(Path.home())} & set(map(str, options["tool_paths"]))


def test_runtime_in_the_home_folder_is_refused(monkeypatch):
    monkeypatch.setattr(_read_scope, "python_runtime_tool_paths", lambda: [str(Path.home())])
    with pytest.raises(SandboxSetupError, match="not HOME"):
        _read_scope.runtime_paths()


def test_home_paths_are_existing_regular_public_files(monkeypatch, tmp_path):
    monkeypatch.setattr("core.sandbox.calibrate._CACHE_DIR", tmp_path / "none")
    monkeypatch.setattr("core.project.project.PROJECTS_DIR", tmp_path / "none", raising=False)
    gnupg = Path.home() / ".gnupg"
    gnupg.mkdir()
    (gnupg / "pubring.kbx").write_text("public")
    (gnupg / "secring.gpg").write_text("private")
    (gnupg / "trustdb.gpg").symlink_to(gnupg / "secring.gpg")
    assert _read_scope.home_paths() == [str(gnupg / "pubring.kbx")]


def test_git_folder_is_granted_only_when_it_points_back(worktree, tmp_path, caplog):
    common = tmp_path / "main/.git"
    assert _read_scope.git_metadata_paths(worktree) == [str(common)]
    assert _read_scope.git_metadata_paths(tmp_path / "main") == []
    # The same link in another folder names a repository that is not its own.
    thief = tmp_path / "thief"
    thief.mkdir()
    shutil.copy(worktree / ".git", thief / ".git")
    assert _read_scope.git_metadata_paths(thief) == []
    (thief / ".git").write_text(f"gitdir: {common}\n")
    assert _read_scope.git_metadata_paths(thief) == []
    assert "does not point back" in caplog.text


def test_submodule_git_folder_is_granted(worktree, tmp_path):
    outer = tmp_path / "outer"
    outer.mkdir()
    _git(outer, "init")
    _git(outer, "-c", "protocol.file.allow=always", "submodule", "add",
         str(tmp_path / "main"), "sub")
    assert _read_scope.git_metadata_paths(outer / "sub") == [str(outer / ".git/modules/sub")]


def test_lost_docker_login_and_borrowed_objects_are_reported(tmp_path, caplog):
    config = Path.home() / ".docker/config.json"
    config.parent.mkdir()
    config.write_text(json.dumps({"auths": {"registry.example.invalid": {"auth": "YTpzZWNyZXQ="}}}))
    (tmp_path / "Dockerfile").write_text("FROM registry.example.invalid/base:1\n")
    alternates = tmp_path / ".git/objects/info/alternates"
    alternates.parent.mkdir(parents=True)
    alternates.write_text("/elsewhere/objects\n")
    with caplog.at_level(logging.WARNING):
        _read_scope.warn_unavailable(tmp_path)
    assert "images on registry.example.invalid are read anonymously" in caplog.text
    assert "borrows objects" in caplog.text
    assert "secret" not in caplog.text and "YTpz" not in caplog.text
