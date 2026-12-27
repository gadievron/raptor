"""Consent resolution for the CLI sandbox disable (`--no-sandbox`).

`--no-sandbox` / `--sandbox none` is reachable by anything that can
compose a command line — including an LLM session assembling a
`python3 raptor.py ...` invocation — and it is globally authoritative
once set. This module supplies the gate that
`core.sandbox.cli._set_cli_state("none")` consults: the disable is a
REQUEST for tier NONE, honoured only when a consent of matching
authority exists. Without one the request is refused loudly (never
silently re-enabled, never downgraded — a refusal, so the operator's
intent is never quietly inverted).

The ONLY consent source is the **minted nonce (per-invocation)**:
``RAPTOR_NO_SANDBOX_NONCE`` carries a 128-bit hex nonce that must
match a mode-0600, uid-owned consent file under the invoking user's
home. A boolean env var would be attacker-typable data (any argv/env
composition could set it); the nonce is only valid when a matching
file exists on disk. Returns ``"nonce"``.

There is deliberately NO interactive-TTY consent arm. Terminal
presence on the process fds carries no authority: a pseudo-terminal
wrapper (``script -qec …``, ``pty.spawn``) gives any composed child
real TTYs on stdin/stderr with no operator present, and the
"pre-existing controlling terminal" signals that might distinguish a
laundered pty from an operator's terminal (session leadership, ctty
coherence, pty age, master-holder ancestry) are all either
manufacturable by the same composer or invalid on real terminal
topologies (terminal multiplexers and sshd hold the pty master from
an ancestor position exactly like a wrapper does). Requiring the
mint instead converts the cheapest bypass from an innocuous-looking
wrapper into an explicit, self-describing, artifact-leaving action.
The gate's honest claim is guardrail-plus-attribution — the
programmatic ``sandbox(disabled=True)`` kwarg is deliberately
ungated, so this was never a boundary against same-uid arbitrary
code execution.

There is deliberately NO standing project consent ("off" is a debug
posture, not a host condition — the project `sandbox-floor` registry
rule "never none" stays exactly as is) and trust markers grant nothing
here (they assert repo provenance, not host-risk acceptance).

Security invariants for the env var:

- It must NOT be added to ``RaptorConfig.SAFE_ENV_ALLOWLIST`` — a
  scanned repo or spawned target must never inherit consent ambiently.
  Propagation across RAPTOR's own worker spine is site-specific and
  explicit (:func:`export_disable_consent`), only from a parent that
  itself holds an accepted consent.
- It IS a member of ``TARGET_ENV_STRIP_SET`` — target-bound envs
  (code under analysis) never see it.
- The consent-file directory derives from ``pwd.getpwuid(...)``, never
  ``$HOME`` — an env-overridden HOME would let a composed command point
  validation at an attacker-staged directory (e.g. inside the scanned
  repo, where the attacker CAN write files).

The unguarded mint path for CI / operators lives OUTSIDE runtime
source by design: ``core/sandbox/scripts/mint-no-sandbox-nonce`` (dev
tool) and the test-suite conftest fixture. The only in-runtime mint is
:func:`export_disable_consent`, which refuses to mint unless the
current process already holds an ACCEPTED consent — it can extend an
existing grant across a spawn boundary, never create one from nothing.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import logging
import math
import os
import pwd
import secrets
import stat
import time
from collections.abc import MutableMapping
from pathlib import Path

from core.security.file_policy import FilePermissionRefused, validate_file_permissions

from . import state

logger = logging.getLogger(__name__)

# Env var carrying the nonce. Never allowlisted in get_safe_env();
# member of TARGET_ENV_STRIP_SET (pinning tests hold both directions).
NONCE_ENV_VAR = "RAPTOR_NO_SANDBOX_NONCE"

# Nonce length: exactly 32 lowercase-hex chars = 128 bits.
# Shorter would start to matter against offline guessing of the
# digest-derived filename (an attacker who can compose env vars gets
# unlimited offline tries at matching an existing consent file);
# longer buys nothing — 128 bits is already far beyond brute force —
# and makes the operator-visible value clumsier to relay. Format is
# pinned exactly (not "at least") so validation is a constant-shape
# comparison with no parser surface.
NONCE_HEX_LEN = 32

# Consent-file freshness window, seconds. A file older than this no
# longer consents. Shorter would make the mint-then-run operator
# window uncomfortably tight (a CI job may queue for minutes between
# the mint step and the RAPTOR invocation); longer approaches the
# standing consent the sandbox-floor registry rule ("never none")
# exists to prevent — per-invocation consent must stay perishable.
# The nonce is deliberately MULTI-USE within the window, not
# consume-on-validation: one exported consent legitimately covers
# several spine children validating independently (the agentic parent
# extends the SAME still-valid nonce into both the scanner and the
# CodeQL-agent child envs, and each child's gate re-validates it), so
# single-use would refuse the second child mid-run. The accepted
# bound: any same-uid process inside the TTL can reuse a live nonce;
# the uid-owner + mode-0600 + TTL checks are the containment.
NONCE_FILE_TTL_S = 600.0

# Upper bound on the consent file size we are willing to read. The
# legitimate content is one 64-char digest line plus the minted_at
# line; 4096 bytes is generous slack for trailing whitespace while
# still refusing to slurp an arbitrarily large planted file. Lower
# would be brittle against harmless editor artifacts (trailing
# newline variants); higher serves no legitimate content.
NONCE_FILE_MAX_BYTES = 4096

# Content line carrying the mint time (epoch seconds). The TTL is
# enforced from THIS value, not the file mtime: mtime is metadata any
# same-uid process can refresh with utimensat(2) without ever holding
# the nonce, so an mtime-keyed TTL was silently extensible. The mint
# time inside the 0600/O_NOFOLLOW-read content participates in the
# same ownership/permission discipline as the digest; the mtime
# freshness check stays as an ADDITIONAL cap, never the authority.
MINTED_AT_PREFIX = "minted_at="

# A minted_at this far in the future is tamper evidence, not clock
# skew (the same stance host_consent._FUTURE_SKEW takes for its grant
# timestamps). Legitimate mints happen on this host moments before
# validation; the allowance only absorbs small cross-filesystem /
# NTP-step wobble.
MINT_FUTURE_SKEW_S = 300.0

# Consent-source label stamped into state / sandbox_info. The nonce
# is the only source; an accepted disable always stamps "nonce".
CONSENT_NONCE = "nonce"

# Single-line refusal: names the flags, why they are gated, and both
# escape hatches (--audit, and the real consent route). The consent
# route is named by DOCUMENTATION ANCHOR, never by runnable
# mint-script path: the refusal is delivered to whoever composed the
# invocation, and for a refused non-interactive composer a
# copy-pasteable mint command is a bypass recipe. Ergonomics
# direction: the legitimate operator pays one docs lookup; security
# direction: the composer gains no runnable path from the refusal
# itself. (A pinned test holds the no-recipe direction — the script
# path must not reappear here.)
REFUSAL_MESSAGE = (
    "--no-sandbox / --sandbox none refused: disabling the sandbox runs "
    "untrusted target code bare, so it needs an explicit minted "
    "consent — RAPTOR_NO_SANDBOX_NONCE (mint procedure: "
    "docs/sandbox.md, \"Disabling the sandbox\") — and this invocation "
    "carries none. To debug enforcement without going bare, keep the "
    "sandbox and pass --audit (logs what enforcement would have "
    "blocked)."
)

_HEX_DIGITS = frozenset("0123456789abcdef")


def _consents_dir() -> Path:
    """Directory holding no-sandbox consent files.

    Derived from the passwd database, NOT ``$HOME``: HOME is plain
    env data, so a composed command line could carry
    ``HOME=/scanned/repo/x`` and point validation at a directory the
    attacker can write to. The passwd entry for the current euid is
    kernel-account truth that argv/env composition cannot move.
    """
    home = pwd.getpwuid(os.geteuid()).pw_dir
    return Path(home) / ".local" / "share" / "raptor" / "consents.d"


def _nonce_digest(nonce: str) -> str:
    """Full SHA-256 hex digest of the nonce string (filename
    derivation only — the content digest is :func:`_consent_digest`)."""
    return hashlib.sha256(nonce.encode("ascii")).hexdigest()


def _consent_digest(nonce: str, minted_line: str) -> str:
    """Content digest binding the nonce to the exact minted_at line.

    Rewriting ``minted_at`` in place (the one field the TTL authority
    reads) invalidates the digest unless the writer holds the nonce —
    a same-uid process with the FILE but not the nonce cannot refresh
    the stamp to extend the consent's life. The file alone still
    replays nothing: the digest is one-way, so neither line recovers
    the presentable env value.
    """
    material = f"{nonce}\n{minted_line}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def _consent_payload(nonce: str, minted_at: float | None = None) -> str:
    """Canonical consent-file content for a nonce: the bound digest
    line, then the minted_at line, newline-terminated."""
    stamp = time.time() if minted_at is None else minted_at
    minted_line = f"{MINTED_AT_PREFIX}{stamp:.6f}"
    return f"{_consent_digest(nonce, minted_line)}\n{minted_line}\n"


def _nonce_filename(nonce: str) -> str:
    """Consent filename for a nonce: digest-derived so a directory
    listing never reveals the presentable value."""
    return f"no-sandbox.{_nonce_digest(nonce)[:32]}"


def _nonce_format_ok(nonce: str) -> bool:
    """Exact-shape check: 32 lowercase-hex chars, nothing else."""
    return (
        isinstance(nonce, str)
        and len(nonce) == NONCE_HEX_LEN
        and all(c in _HEX_DIGITS for c in nonce)
    )


def _nonce_file_consents(path: Path, nonce: str) -> bool:
    """Validate one consent file against a presented nonce. Fail closed.

    Checks, in order: O_NOFOLLOW open (a symlink at the consent path
    is refused, not followed — a same-uid convenience symlink is not a
    consent), regular file, owned by the current euid, no group/other
    permission bits, bounded size, fresh mtime (an additional cap —
    see below), a fresh in-content ``minted_at`` stamp, and a digest
    line equal to the SHA-256 digest binding the presented nonce to
    that exact ``minted_at`` line (constant-time compare; see
    :func:`_consent_digest` — an in-place stamp rewrite without the
    nonce breaks the digest). The TTL authority is the ``minted_at``
    value INSIDE the file content: mtime can be refreshed with
    utimensat(2) by any same-uid process without holding the nonce,
    so it only ever tightens (a stale or future mtime still refuses),
    never extends. A file without a parseable ``minted_at`` does not
    consent (fail closed). Storing the digest — not the nonce — means
    the file alone (a leaked backup, a copied home directory) can
    never be replayed as the env var.
    """
    try:
        fd = os.open(
            str(path),
            os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
        )
    except OSError:
        return False
    read_failed = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        try:
            validate_file_permissions(st, owner_uid=os.geteuid(), forbidden_mode_bits=0o077)
        except FilePermissionRefused:
            return False
        if st.st_size > NONCE_FILE_MAX_BYTES:
            return False
        now = time.time()
        age = now - st.st_mtime
        # Additional cap, not the TTL authority (that is minted_at in
        # the content below): negative age (mtime in the future) fails
        # closed too — a legitimate mint is always in the past on the
        # same host.
        if not (0 <= age <= NONCE_FILE_TTL_S):
            return False
        chunks = []
        remaining = NONCE_FILE_MAX_BYTES + 1
        while remaining:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > NONCE_FILE_MAX_BYTES:
            return False
        lines = [line.strip()
                 for line in data.decode("ascii", errors="replace")
                 .splitlines()]
        digest_line = lines[0] if lines else ""
        minted_line: str | None = None
        minted_at: float | None = None
        for line in lines[1:]:
            if line.startswith(MINTED_AT_PREFIX):
                minted_line = line
                try:
                    minted_at = float(line[len(MINTED_AT_PREFIX):])
                except ValueError:
                    return False
                break
        # No parseable mint time → no consent (fail closed): the TTL
        # cannot be enforced from metadata alone (see docstring).
        if (minted_line is None or minted_at is None
                or not math.isfinite(minted_at)):
            return False
        content_age = now - minted_at
        if content_age > NONCE_FILE_TTL_S:
            return False
        if content_age < -MINT_FUTURE_SKEW_S:
            # Future-dated mint beyond the skew allowance is tamper
            # evidence (a pre-dated file trying to outlive the TTL).
            return False
        # The digest binds the nonce to the exact (stripped) minted_at
        # line, so the stamp the TTL just trusted is the stamp the
        # nonce holder wrote.
        return hmac.compare_digest(
            digest_line, _consent_digest(nonce, minted_line))
    except OSError:
        return False
    except BaseException:
        read_failed = True
        raise
    finally:
        try:
            os.close(fd)
        except OSError:
            # Keep cancellation/body errors primary, but a close-only
            # failure must still prevent successful metadata I/O.
            if not read_failed:
                raise


def _presented_nonce_valid(nonce: str) -> bool:
    """True when the presented env-var nonce matches a valid, fresh,
    uid-owned consent file. Any error → False (fail closed)."""
    try:
        if not _nonce_format_ok(nonce):
            return False
        return _nonce_file_consents(
            _consents_dir() / _nonce_filename(nonce), nonce)
    except Exception:  # noqa: BLE001 — consent resolution must fail closed
        return False


def resolve_disable_consent() -> str | None:
    """Resolve the consent source for a CLI sandbox disable.

    Returns ``"nonce"`` or ``None`` (refuse). The minted nonce is the
    ONLY consent source — the process fds are never probed, because
    real TTYs on stdin/stderr are one pty wrapper away for any
    composer and therefore carry no authority (see the module
    docstring). Every validation failure resolves toward None — fail
    closed.
    """
    nonce = os.environ.get(NONCE_ENV_VAR)
    if nonce is not None and _presented_nonce_valid(nonce):
        return CONSENT_NONCE
    return None


def _sweep_expired(consents_dir: Path) -> None:
    """Best-effort removal of expired consent files (mint-time
    housekeeping — per-spawn mints would otherwise accumulate)."""
    try:
        now = time.time()
        for entry in consents_dir.iterdir():
            if not entry.name.startswith("no-sandbox."):
                continue
            try:
                st = entry.lstat()
                if not stat.S_ISREG(st.st_mode):
                    continue
                if now - st.st_mtime > NONCE_FILE_TTL_S:
                    entry.unlink()
            except OSError:
                continue
    except OSError:
        pass


def _mint_nonce(consents_dir: Path | None = None) -> str:
    """Mint a fresh nonce + consent file; returns the nonce.

    Module-private: the only runtime caller is
    :func:`export_disable_consent`, which is guarded on an already-
    accepted consent. The unguarded CI/operator mint path lives
    outside runtime source (core/sandbox/scripts/, tests conftest).
    """
    d = consents_dir if consents_dir is not None else _consents_dir()
    from core.security.private_folder import ensure_private_folder
    ensure_private_folder(d)
    _sweep_expired(d)
    nonce = secrets.token_hex(NONCE_HEX_LEN // 2)
    path = d / _nonce_filename(nonce)
    fd = os.open(
        str(path),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
        0o600,
    )
    write_failed = False
    try:
        remaining = memoryview(_consent_payload(nonce).encode("ascii"))
        while remaining:
            written = os.write(fd, remaining)
            if written <= 0:
                raise OSError(errno.EIO, "consent digest write made no progress")
            remaining = remaining[written:]
    except BaseException:
        write_failed = True
        raise
    finally:
        try:
            os.close(fd)
        except OSError:
            # Keep cancellation/body errors primary, but a close-only
            # failure must still prevent successful metadata I/O.
            if not write_failed:
                raise
    return nonce


def export_disable_consent(env: MutableMapping[str, str]) -> None:
    """Extend this process's ACCEPTED disable consent to one child env.

    RAPTOR pipeline parents (e.g. the agentic orchestrator) spawn
    scanner workers with ``stdout/stderr=PIPE`` and a
    ``get_safe_env()``-scrubbed environment, forwarding the sandbox
    flags on the worker command line. The scrub would drop the
    parent's nonce, so the worker's own gate would refuse — a parent
    that already
    holds an accepted consent injects a valid nonce into the specific
    child env here. This is consent PROPAGATION, not creation: when
    the current process is not in the accepted-disable state, this
    function does nothing (it can never mint a grant from nothing).

    Reuses the parent's own env nonce when it is still valid (the
    common lane), otherwise mints a fresh file (the lane where the
    parent's nonce aged out mid-run).
    """
    if not (state._cli_sandbox_disabled
            and state._cli_sandbox_disable_consent):
        return
    nonce = os.environ.get(NONCE_ENV_VAR)
    if nonce is None or not _presented_nonce_valid(nonce):
        nonce = _mint_nonce()
    env[NONCE_ENV_VAR] = nonce


def passthrough_nonce_env(env: MutableMapping[str, str]) -> None:
    """Forward an inherited nonce var to one child env, verbatim.

    For RAPTOR spine processes that scrub the child environment via
    ``get_safe_env()`` but do NOT parse the sandbox flags themselves
    (``raptor.py`` forwards argv to ``raptor_<mode>.py``, which does
    the parsing): the scrub would silently drop a CI-minted nonce
    before it reaches the process that runs the gate. Copying the
    variable grants nothing by itself — consent still requires the
    matching uid-owned consent file, which the CHILD validates — so
    this is capability forwarding along RAPTOR's own worker spine,
    not an allowlist entry (the var stays out of SAFE_ENV_ALLOWLIST;
    generic/target-bound children never inherit it).
    """
    nonce = os.environ.get(NONCE_ENV_VAR)
    if nonce is not None:
        env[NONCE_ENV_VAR] = nonce
