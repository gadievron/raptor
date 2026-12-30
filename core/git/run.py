"""One hardened runner for plain (non-sandboxed) git subprocesses.

Every module that shells out to git against a repository it does not
fully control — a scanned target, an internet-sourced clone, even a
self-generated fixture tree — needs the same three pieces:

  * argv from :mod:`core.git.clone`'s safety helpers (per-invocation
    ``-c`` overrides neutralising hostile ``.git/config`` vectors —
    fsmonitor / hooksPath / filters / pagers, the CVE-2024-32002
    family; the readonly variant additionally refuses every
    transport);
  * the sanitised git env (:func:`core.git.clone.get_safe_git_env`;
    network invocations keep the operator's proxy vars — git dials
    the remote directly, and on mandatory-egress-proxy hosts a fetch
    has no route without them);
  * byte-bounded capture — never plain ``capture_output=True``: the
    repo controls the output size, so an unbounded read hands memory
    allocation to whatever the repo prints.

:func:`run_git` is the single home for that combination. Callers keep
their own error contracts (bool / ``None`` / raise) as thin shims over
the returned ``CompletedProcess`` and the propagated exceptions.

Deliberate non-consumers (each already bounded, each a different
execution substrate):

  * ``core.audit.git_oracle`` runs git INSIDE the sandbox
    (``core.sandbox.context.run`` with ``max_capture_bytes``) — a
    stronger isolation posture this plain runner does not provide.
  * ``cve_env.tools.source_build`` adapts the package-wide
    ``RunOutcome`` contract over ``core.container.proc.run_cli``
    (read-boundary bounded, never raises) — rebuilding ``RunOutcome``
    semantics here would add a copy, not remove one.
  * ``core.run.provenance``'s trusted-checkout branch must keep
    working on degraded installs where ``core.config`` (required by
    this module's env helper) cannot import; only its untrusted-repo
    branch rides this runner (lazily, inside its never-raise
    envelope).
"""

from __future__ import annotations

import subprocess
from typing import TYPE_CHECKING, Any

from core.git.clone import (
    get_safe_git_env,
    safe_git_command,
    safe_git_readonly_command,
)
from core.sandbox._capture import BoundedCommunicator, record_truncation

if TYPE_CHECKING:  # pragma: no cover — type-only imports
    from collections.abc import Mapping, Sequence
    from pathlib import Path

# Default wall-clock bound per git invocation. Low enough that a hung
# transport or a lock-wedged repository cannot stall a pipeline stage
# indefinitely; high enough for full-history log/diff plumbing on
# large real-world repos (the dataflow harvesters' working ceiling).
DEFAULT_TIMEOUT_S = 60

# Default per-stream capture bound. Large enough for the biggest
# legitimate outputs callers parse (a full ``git log --name-only``
# over a large history runs to a few MB); small enough that a hostile
# repo cannot balloon host memory through a crafted log or blob —
# overflow is drained and discarded at the read boundary, never
# buffered.
DEFAULT_CAPTURE_BYTES = 8 * 1024 * 1024

__all__ = ["DEFAULT_CAPTURE_BYTES", "DEFAULT_TIMEOUT_S", "run_git"]


def run_git(
    args: Sequence[str],
    *,
    repo: Path | str | None = None,
    network: bool = False,
    timeout: float = DEFAULT_TIMEOUT_S,
    capture_cap: int = DEFAULT_CAPTURE_BYTES,
    text: bool = True,
    env_overrides: Mapping[str, str] | None = None,
    hooks_checked: bool = False,
) -> subprocess.CompletedProcess[Any]:
    """Run one hardened git command with byte-bounded capture.

    ``args`` is the git argv WITHOUT the leading ``git`` (e.g.
    ``["rev-parse", "HEAD"]``). ``repo`` prepends ``-C <repo>`` so the
    invocation addresses that repository without a ``cwd`` change.

    ``network=False`` (the default) builds the STRICT read-only argv —
    ``protocol.allow=never``, no transport can ever engage — over the
    fully-stripped env. ``network=True`` (clone / fetch) keeps the
    per-protocol pins and the operator's proxy vars instead; pass it
    only for invocations that genuinely dial a remote.

    ``text=True`` decodes with ``errors="replace"`` (repo-controlled
    bytes must never crash the caller's parse); ``text=False`` returns
    raw bytes for callers that hash or verify content themselves.

    ``env_overrides`` lays caller pins (e.g. a fixture-commit
    identity) over the sanitised env — additions ride on top, the
    allowlist base is never widened by removal.

    ``hooks_checked=True`` is for commands that write to a repository of
    RAPTOR's own; see :func:`core.git.clone.safe_git_command`.

    Returns a ``CompletedProcess`` whose transport-truncation facts
    ride OUT OF BAND (readable via
    :func:`core.sandbox.capture_truncated`); the in-band marker is
    display-only and must never be parsed from the data stream. The
    exit status is never checked here. ``TimeoutExpired`` kills the
    child and propagates, matching the ``subprocess.run`` semantics
    callers catch; ``OSError`` (git missing) propagates likewise.
    """
    prefix: tuple[str, ...] = ("-C", str(repo)) if repo is not None else ()
    if network:
        argv = safe_git_command(*prefix, *args, hooks_checked=hooks_checked)
    else:
        argv = safe_git_readonly_command(*prefix, *args, hooks_checked=hooks_checked)
    env = get_safe_git_env(preserve_proxy=network)
    if env_overrides:
        env.update(env_overrides)
    text_kwargs: dict[str, Any] = (
        {"text": True, "errors": "replace"} if text else {}
    )
    proc = subprocess.Popen(
        argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, **text_kwargs,
    )
    capture = BoundedCommunicator(int(capture_cap))
    capture.attach(proc)
    try:
        out, err = capture.communicate(timeout=timeout)
    except BaseException:
        proc.kill()
        proc.wait()
        raise
    result: subprocess.CompletedProcess[Any] = subprocess.CompletedProcess(
        argv, proc.returncode, out, err,
    )
    out_t, err_t = capture.truncated_flags()
    record_truncation(result, stdout=out_t, stderr=err_t)
    return result
