"""Git operations — sandbox-routed clone / fetch / ls-remote + URL allowlist.

Public entry points:

  - ``validate_repo_url(url)``: regex allowlist for github / gitlab
    HTTPS + SSH URLs. Designed to fail-closed: anything not matching
    is rejected. Used by ``clone_repository`` / ``fetch_commit``
    (which are scoped to GitHub + GitLab); ``ls_remote`` is wider
    and accepts a caller-supplied hostname allowlist instead.

  - ``clone_repository(url, target, depth=1)``: shallow clone routed
    through ``core.sandbox.run_untrusted`` with the egress proxy
    pinned to the github / gitlab hostnames. Equivalent to the
    semantics ``packages/static-analysis/scanner.py:safe_clone`` had
    pre-centralisation (and which scanner.py now imports from here).

  - ``fetch_commit(repo_dir, url, sha, depth=5)``: targeted fetch of
    a specific commit into an existing or fresh git directory. Right
    primitive when the caller already knows the SHA and a clone of
    HEAD wouldn't reach it (old fixes, deleted-branch commits). Same
    sandbox / proxy / env / timeout posture as ``clone_repository``.

  - ``ls_remote(url, *, proxy_hosts)``: read-only ref enumeration
    against arbitrary forges. Caller supplies the proxy allowlist
    because consumers (cve_diff's agent, etc.) cover wider host sets
    than the github/gitlab pair. SSRF / DNS-rebinding / private-IP
    block enforced by ``core.sandbox.proxy`` regardless of allowlist
    breadth.

  - ``get_safe_git_env(preserve_proxy=False)``: sanitised env for git
    subprocesses (safe-env allowlist plus the GIT_ENV_VARS
    prompt/askpass pins). ``preserve_proxy=True`` keeps the operator's
    proxy vars for fetches that dial a remote outside the sandbox
    egress proxy.

  - ``safe_git_command(*args)`` / ``safe_git_readonly_command(*args)``:
    build git argv lists with per-invocation ``-c`` safety overrides
    for commands operating on a target repository (cloned from an
    untrusted source). The readonly variant additionally refuses every
    transport (``protocol.allow=never``) — use it for local-only reads;
    never for network operations. Neither lets git start a hook named in
    the repository's settings; commands that write to a repository of
    RAPTOR's own pass ``hooks_checked=True``.

  - ``run_git(args, *, repo=None, network=False, ...)``: the one
    plain-subprocess git runner — the safety argv above, the
    sanitised env, and byte-bounded capture in a single call. Modules
    that shell out to git directly should ride this instead of
    re-wrapping ``subprocess.run`` (see ``core.git.run``).

  - ``probe_worktree_dirt(repo)`` / ``WorktreeDirt``: the one way to
    ask whether a TARGET repo's working tree is dirty. ``git status``
    and even worktree-side plumbing (``diff-index HEAD``,
    ``ls-files -m``) re-hash racily-clean entries through the repo's
    own clean-filter chain — command execution from a hostile
    ``.git``. This probe compares index stat data against ``os.lstat``
    instead and never lets git open a worktree file (see
    ``core.git.dirty``).

The sandbox routing is the security-load-bearing piece. Pre-#210 this
module would have been a plain subprocess wrapper; post-#210 every
clone, fetch, or ls-remote of an untrusted URL passes through
namespace + Landlock + a network namespace pinned to a hostname
allowlist. ``git`` itself runs as the untrusted process — a malicious
server-side hook on a forked clone (or a compromised mirror) is
contained.
"""

from __future__ import annotations

from core.git.clone import (
    clone_repository,
    fetch_commit,
    get_safe_git_env,
    ls_remote,
    safe_git_command,
    safe_git_readonly_command,
)
from core.git.dirty import WorktreeDirt, probe_worktree_dirt
from core.git.run import run_git
from core.git.validate import validate_repo_url

__all__ = [
    "WorktreeDirt",
    "clone_repository",
    "fetch_commit",
    "get_safe_git_env",
    "ls_remote",
    "probe_worktree_dirt",
    "run_git",
    "safe_git_command",
    "safe_git_readonly_command",
    "validate_repo_url",
]
