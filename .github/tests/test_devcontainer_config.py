"""Devcontainer configuration shape pins.

The devcontainer is where operators run RAPTOR against untrusted
repos with their real credentials mounted in — its config IS security
posture, so the load-bearing shapes are pinned here rather than
trusted to review:

* every home-directory mount must target the ``remoteUser``'s home —
  a mount under another user's home is dead weight AT BEST (the
  intended consumer never reads it) and credential exposure at worst
  (readable via sudo while never serving its purpose);
* the Dockerfile's runtime USER and devcontainer ``remoteUser`` must
  agree, or the home-mount rule above pins the wrong home.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEVCONTAINER = REPO_ROOT / ".devcontainer" / "devcontainer.json"
DOCKERFILE = REPO_ROOT / ".devcontainer" / "Dockerfile"


def _load_devcontainer() -> dict:
    """Parse the JSONC devcontainer file (full-line // comments)."""
    text = DEVCONTAINER.read_text(encoding="utf-8")
    text = re.sub(r"^\s*//.*$", "", text, flags=re.MULTILINE)
    return json.loads(text)


def _mount_fields(mount: str) -> dict[str, str]:
    fields = {}
    for part in mount.split(","):
        key, _, value = part.partition("=")
        fields[key.strip()] = value.strip()
    return fields


def test_remote_user_matches_dockerfile_runtime_user():
    cfg = _load_devcontainer()
    remote_user = cfg.get("remoteUser", "root")
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    users = re.findall(r"^USER\s+(\S+)", dockerfile, flags=re.MULTILINE)
    assert users, "Dockerfile declares no runtime USER"
    assert users[-1] == remote_user, (
        f"devcontainer remoteUser={remote_user!r} but the Dockerfile's "
        f"runtime USER is {users[-1]!r} — the home-mount pins below "
        "would police the wrong home directory"
    )


def test_home_mounts_target_the_remote_users_home():
    """A host credential directory mounted under the WRONG user's home
    is never read by the intended consumer (fresh unauthenticated
    state every container) while the operator's real credentials sit
    readable elsewhere in the container. The ~/.claude mount once
    targeted /root/.claude with remoteUser=vscode — dead credential
    mount in a container that analyzes untrusted repos."""
    cfg = _load_devcontainer()
    remote_user = cfg.get("remoteUser", "root")
    home = "/root" if remote_user == "root" else f"/home/{remote_user}"
    mounts = cfg.get("mounts", [])
    # Anti-vacuity floor: this lint exists BECAUSE home-targeted
    # mounts exist. If the mounts list empties (or the key is renamed
    # by a schema change) the loop below runs zero times and the lint
    # reads green forever — fail loudly instead so the pin is
    # re-pointed rather than silently retired.
    assert mounts, (
        "devcontainer declares no mounts — the home-mount lint has "
        "no subject matter; if the mounts were removed on purpose, "
        "retire this pin with them"
    )
    offenders = []
    home_targeted = 0
    for mount in mounts:
        fields = _mount_fields(mount)
        target = fields.get("target", "")
        if target.startswith(("/root/", "/home/")):
            home_targeted += 1
            if not (target == home or target.startswith(home + "/")):
                offenders.append(target)
    assert home_targeted, (
        "no mount targets a home directory — the home-mount lint "
        "inspected nothing (mount strings may have changed shape)"
    )
    assert not offenders, (
        f"mount target(s) {offenders} live under a home directory that "
        f"is not remoteUser {remote_user!r}'s home ({home}) — the "
        "intended consumer resolves ~ there and will never read them"
    )


def test_default_run_args_are_not_privileged():
    """RAPTOR's own threat model treats scanned repos as hostile
    (SECURITY: UNTRUSTED REPOS; the sandbox machinery). Under
    ``--privileged`` + passwordless sudo + host-secret bind mounts, a
    single in-container escalation is host-equivalent BY CONFIGURATION
    — the sandbox layers defend the host only because the container
    boundary they back onto exists. --privileged is the documented
    OPT-IN rr recording profile (a local runArgs edit), never the
    default posture."""
    cfg = _load_devcontainer()
    run_args = cfg.get("runArgs", [])
    assert "--privileged" not in run_args, (
        "the default devcontainer posture regressed to --privileged; "
        "rr recording is an opt-in local edit, not the default"
    )


def test_claude_mount_serves_the_cli_user():
    """Direction pin for the fix itself: the ~/.claude mount exists
    and lands where the claude CLI (running as remoteUser) resolves
    ``~/.claude``."""
    cfg = _load_devcontainer()
    remote_user = cfg.get("remoteUser", "root")
    home = "/root" if remote_user == "root" else f"/home/{remote_user}"
    claude_targets = [
        _mount_fields(m).get("target", "")
        for m in cfg.get("mounts", [])
        if ".claude" in m
    ]
    assert claude_targets, "the ~/.claude mount disappeared entirely"
    assert claude_targets == [f"{home}/.claude"], claude_targets


def test_nested_sandbox_runtime_retains_container_boundary():
    args = _load_devcontainer()['runArgs']
    assert 'apparmor=unconfined' in args
    assert 'systempaths=unconfined' in args
    assert not any('SYS_ADMIN' in arg or 'pid=host' in arg or 'network=host' in arg for arg in args)


def test_installed_tools_are_within_reach_of_the_runtime_user():
    """/root is closed to the runtime user, so nothing that a build step installs may stay there."""
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    steps = re.sub(r"\\\n", " ", re.sub(r"^\s*#.*\n", "", dockerfile, flags=re.MULTILINE)).splitlines()
    installs = [step for step in steps if "uv tool install" in step]
    assert installs
    for step in installs:
        assert "UV_TOOL_DIR=/usr/local/" in step and "UV_TOOL_BIN_DIR=/usr/local/bin " in step
        assert "UV_PYTHON_DOWNLOADS=never" in step  # uv would put a Python of its own below /root.
        assert "rm -f /usr/local/share/uv/tools/.lock" in step  # Everybody may write to it.
    assert "/root/.local" not in dockerfile
    assert "uv tool install" not in _load_devcontainer()["postCreateCommand"]


def test_publication_starts_the_tools_as_the_runtime_user():
    workflow = (REPO_ROOT / ".github/workflows/dockerhub-publish.yml").read_text(encoding="utf-8")
    check = workflow.split('test "$(id -un)" = vscode', 1)[1].split("- name: Publish verified image", 1)[0]
    for command in ("semgrep --version", "claude --version", "uv --version", "command -v codeql"):
        assert command in check
    # What the user could change, and not only what everybody could. Only our own tools stop the publication.
    ours, others = check.split("# The rest comes from the base image", 1)
    assert "for tool in semgrep pysemgrep claude uv codeql;" in ours
    assert "find $installed ! -type l -writable)" in ours and "exit 1" in ours
    assert "find /usr/local/bin ! -type l -writable" in others and "::warning::" in others.split("python3", 1)[0]


def test_the_checkout_does_not_hide_the_installed_tools():
    """packages/semgrep on the module path would be found before the installed Semgrep."""
    value = re.search(r'^ENV PYTHONPATH="([^"]+)"', DOCKERFILE.read_text(encoding="utf-8"), re.MULTILINE)[1]
    assert value == "/workspaces/raptor"
    workflow = (REPO_ROOT / ".github/workflows/dockerhub-publish.yml").read_text(encoding="utf-8")
    assert re.search(r'target=/workspaces/raptor,readonly \\\n\s+"\$browser_image" semgrep --version', workflow)
