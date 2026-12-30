"""What the sandboxed SCA agent may read besides its target and output.

The agent runs with restricted reads. Its grants are exact: RAPTOR's own code,
the Python runtime, the git metadata of a linked worktree or submodule, and a
few named files under the home folder that change scan results. The home folder,
the models config and folders that hold credentials are never granted.
"""

from __future__ import annotations

import logging
import os
import site
from pathlib import Path

from core.sandbox import SandboxSetupError
from core.sandbox.python_paths import _home_roots, python_runtime_tool_paths
from core.security.log_sanitisation import escape_nonprintable

logger = logging.getLogger(__name__)

_CODE_ROOT = Path(__file__).resolve().parents[2]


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


def warn_unavailable(target: Path) -> None:
    """Say what the restricted agent cannot use, instead of dropping it silently."""
    for note in unavailable(target):
        logger.warning("sca: %s", note)


def unavailable(target: Path) -> list[str]:
    """What the restricted agent cannot use for *target*, one sentence each."""
    notes = []
    if (target / ".git").exists() and (
            Path.home() / ".gnupg/public-keys.d/pubring.db").is_file():
        notes.append(
            "GnuPG keeps its public keys in its key daemon (use-keyboxd), which "
            "the SCA agent cannot reach; signed commits may count as unverified")
    config = Path(os.environ.get("DOCKER_CONFIG") or Path.home() / ".docker") / "config.json"
    if not config.is_file():
        return notes
    from core.oci.auth import lookup_credentials
    from .dockerfile_from import image_source_registry_hosts
    try:
        private = [host for host in image_source_registry_hosts(target)
                   if lookup_credentials(host)]
    except Exception as error:  # noqa: BLE001 - advice only, over hostile manifests
        logger.debug("sca: registry login check failed: %s", type(error).__name__)
        return notes
    if private:
        hosts = ", ".join(escape_nonprintable(host) for host in private)
        notes.append(
            f"Docker logins are not shared with the SCA agent; images on {hosts} are "
            "read anonymously. Run `raptor-sca` on this project to use the login")
    return notes
