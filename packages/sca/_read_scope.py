"""What the sandboxed SCA agent may read besides its target and output.

The agent runs with restricted reads. Its grants are exact: RAPTOR's own code,
the Python runtime, the git metadata of a linked worktree or submodule, and a
few named files under the home folder that change scan results. The home folder,
the models config and folders that hold credentials are never granted.
"""

from __future__ import annotations

import logging
import os
import re
import site
from pathlib import Path

from core.sandbox import SandboxSetupError
from core.sandbox.python_paths import _home_roots, python_runtime_tool_paths
from core.security.log_sanitisation import escape_nonprintable

logger = logging.getLogger(__name__)

_CODE_ROOT = Path(__file__).resolve().parents[2]
_MAX_LINK_BYTES = 4096
_MAX_CONFIG_BYTES = 256 * 1024
_WORKTREE_RE = re.compile(r"^\s*worktree\s*=\s*(.+?)\s*$", re.MULTILINE)


def _covers_home(path: Path) -> bool:
    return any(path == home or path in home.parents for home in _home_roots())


def runtime_paths() -> list:
    """RAPTOR's code and the interpreter that runs it."""
    paths: list = [str(_CODE_ROOT / "core"), str(_CODE_ROOT / "packages"),
                   *python_runtime_tool_paths()]
    user_site = site.getusersitepackages()
    if site.ENABLE_USER_SITE and Path(user_site).is_dir():
        paths.append(str(Path(user_site).resolve()))
    if any(_covers_home(Path(path).resolve()) for path in paths):
        raise SandboxSetupError(
            "the SCA runtime requires dedicated code directories, not HOME or its ancestors")
    return paths


def home_paths() -> list[str]:
    """Existing files and folders under HOME that the agent's results depend on.

    Public keys and their trust decide whether git calls a commit signature
    good; the private keys beside them stay hidden. The host override names the
    registries a resolver may reach; the models config beside it stays hidden.
    The profiles are recorded tool measurements that name registry hosts. The
    project list says which project's graph the target belongs to.
    """
    from core.project.project import PROJECTS_DIR
    from core.sandbox.calibrate import cache_dir
    from .resolvers._proxy_hosts import _OVERRIDE_CONFIG_PATH

    gnupg = Path.home() / ".gnupg"
    paths = [gnupg / name for name in ("pubring.kbx", "pubring.gpg", "trustdb.gpg")]
    paths.append(_OVERRIDE_CONFIG_PATH)
    # A link could name any file, so only regular files are granted.
    found = [str(path) for path in paths if path.is_file() and not path.is_symlink()]
    found += [str(folder) for folder in (cache_dir(), PROJECTS_DIR)
              if folder.is_dir() and not folder.is_symlink() and not _covers_home(folder)]
    return found


def _read_text(path: Path, limit: int) -> str:
    from .parsers import _safe_read
    return _safe_read.read_bounded(path, max_bytes=limit, follow_symlinks=False) or ""


def git_metadata_paths(target: Path) -> list[str]:
    """The git folder of a linked worktree or submodule at ``target``.

    There ``.git`` is a file naming a folder outside the target. A hostile
    target can write any name in it, so the named folder must itself point
    back at this target, which only git writes there.
    """
    link = target / ".git"
    if link.is_symlink() or not link.is_file():
        return []
    text = _read_text(link, _MAX_LINK_BYTES)
    if not text.startswith("gitdir:"):
        return []
    try:
        gitdir = (target / text[len("gitdir:"):].strip()).resolve()
        back = _read_text(gitdir / "gitdir", _MAX_LINK_BYTES).strip()
        if back and gitdir.parent.name == "worktrees":
            owned = (gitdir / back).resolve() == link.resolve()
            granted = gitdir.parent.parent
        else:
            worktree = _WORKTREE_RE.search(_read_text(gitdir / "config", _MAX_CONFIG_BYTES))
            owned = bool(worktree) and (
                gitdir / worktree[1].strip('"')).resolve() == target.resolve()
            granted = gitdir
        usable = (owned and (granted / "HEAD").is_file()
                  and (granted / "objects").is_dir() and not _covers_home(granted))
    except (OSError, RuntimeError, ValueError):
        usable = False
    if not usable:
        logger.warning(
            "sca: the git folder named by %s does not point back at it; commit "
            "history and signature checks are skipped",
            escape_nonprintable(str(link)))
        return []
    return [str(granted)]


def warn_unavailable(target: Path) -> None:
    """Say what the restricted agent cannot use, instead of dropping it silently."""
    alternates = target / ".git" / "objects" / "info" / "alternates"
    if alternates.is_file():
        # The target names these folders, so they are not granted on its word.
        logger.warning(
            "sca: this clone borrows objects from another repository, which the SCA "
            "agent cannot read; commit history and signature checks may be skipped. "
            "Run `git repack -a -d` and remove .git/objects/info/alternates to include them")
    config = Path(os.environ.get("DOCKER_CONFIG") or Path.home() / ".docker") / "config.json"
    if not config.is_file():
        return
    from core.oci.auth import lookup_credentials
    from .dockerfile_from import image_source_registry_hosts
    try:
        private = [host for host in image_source_registry_hosts(target)
                   if lookup_credentials(host)]
    except Exception as error:  # noqa: BLE001 - advice only, over hostile manifests
        logger.debug("sca: registry login check failed: %s", type(error).__name__)
        return
    if private:
        logger.warning(
            "sca: Docker logins are not shared with the SCA agent; images on %s are "
            "read anonymously. Run `raptor-sca` on this project to use the login",
            ", ".join(escape_nonprintable(host) for host in private))
