"""HMAC provenance for sandbox telemetry consumed by triage.

The triage classifier's inputs live inside the run output directory —
a tree the sandboxed TARGET holds Landlock write access to while it
runs. ``proxy-events.jsonl`` is appended by the parent between spawns,
so a hostile target can append forged lines, truncate it, or pre-plant
a whole file (including a ``sandbox-summary.json`` for runs where the
real summariser never writes one because there were no denials). The
denials stream itself is already covered by the evidence-fd machinery
(core/sandbox/evidence.py); this module covers the artifacts that are
not.

Writers stamp each artifact with an HMAC-SHA256 token over the exact
fields triage acts on; triage verifies and demotes records that fail.
Key-handling discipline follows core/sage/rowmac.py's fd-fstat reads,
with one deliberate divergence: an on-disk key whose STATE no honest
writer produces (group/other permission bits, a planted symlink, a
non-regular file, over-length content) is treated as TAMPER — the
object is quarantined beside the key (evidence preserved), a tamper
marker is appended (see ``tamper_marker_path``), and a fresh key is
created. Refusing forever instead — the rowmac behaviour — turned a
same-uid ``chmod g+r`` (cheap from any lane whose DAC reaches the
key; Landlock has no metadata rights) into a persistent integrity
DoS: ``key_usable()`` stayed False and triage accepted telemetry at
legacy confidence for every future run. Post-quarantine, tokens
minted under the old key FAIL verification, so triage fails toward
tampering — the honest verdict. Foreign-owned or unreadable keys stay
refused (unattributable; never recovered over another principal's
object), and verification failure remains a demote path, never an
error.

POSTURE DEPENDENCY — what a verifying token actually proves. The key
lives outside the run output directory (the tree the target holds
WRITE access to), but it is NOT outside every sandbox-readable tree:
only a mount namespace (pivoted rootfs) or a read allowlist
(``restrict_reads``) hides it from the child. On read-unrestricted
postures — the Landlock-only default of the ``full`` / ``target_run``
profiles, and macOS runs without ``restrict_reads`` — a hostile
target can read the key and mint valid tokens for forged telemetry.
The spawn layer records each run's posture via
``core.sandbox.summary.record_run_posture``; triage demotes
token-verified telemetry to legacy confidence when the posture could
not have hidden the key. A verifying token therefore means "written
by a key-holder" — only under a key-hiding posture does that narrow
to "written by the parent".

Key
    ``<passwd home>/.local/share/raptor/telemetry-mac.key`` — the XDG
    data layout under the PASSWD-DERIVED home, never ``$HOME`` or
    ``$XDG_DATA_HOME``: both survive ``get_safe_env()`` (allowlisted
    for ordinary tools), so an env-steered key path would let a
    composed invocation point verification at an attacker-staged key
    and mint "verified" forged telemetry. Deliberately a
    SEPARATE key from rowmac's: per-purpose keys keep reset/rotation
    semantics scoped — deleting the SAGE key is SAGE's documented
    reset and must not also invalidate sandbox telemetry provenance,
    and vice versa. No rotation: deleting the key makes existing
    tokens fail verification (legacy-demote), and new runs re-key
    lazily.

Every ``fields`` mapping MUST carry a ``kind`` entry naming the
artifact class (``proxy-event``, ``sandbox-summary``) — domain
separation so a token minted for one artifact class can never verify
as another.
"""

from __future__ import annotations

from collections.abc import Callable

import errno
import hashlib
import hmac
import json
import os
import pwd
import secrets
import stat
import time
from pathlib import Path

from core.logging import get_logger
from core.sandbox.evidence import _unique_evidence_object
from core.security.log_sanitisation import sanitise_exception_message, sanitise_for_terminal
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping

logger = get_logger(__name__)

_KEY_LEN = 32

# Sentinel: a key file EXISTS but is unusable in a way this module
# cannot attribute or safely recover from (foreign owner, unreadable).
# Distinct from "absent" — a refused key is never used and never
# replaced.
_REFUSED = object()


class _TamperedKey:
    """A key whose ON-DISK STATE can only be the product of tampering
    (or debris no honest writer produces): permission bits granted to
    group/other on an own-uid regular file (the creator opens with
    0600 atomically — umask can only narrow that), a symlink at the
    key path, a non-regular file, extra hard links, or over-length
    content (a partial 32-byte creation write can be SHORT, never long).

    Deliberately NOT ``_REFUSED``: refusing forever turns a same-uid
    ``chmod g+r`` — cheap from any lane whose DAC reaches the key,
    since Landlock has no metadata rights — into a persistent
    integrity DoS where ``key_usable()`` stays False and triage
    accepts telemetry at legacy confidence for every FUTURE run until
    an operator notices. Tamper is instead handled by quarantining the
    object (evidence preserved), recording a tamper marker, and
    re-keying — old tokens then FAIL verification, so triage fails
    toward tampering rather than toward acceptance.

    Stable SHORT content stays on the refusal path: it is the one
    shape that overlaps an honest creation race (winner crashed or
    stalled between its O_EXCL create and its write), and quarantining
    a slow winner's file mid-write would split-brain the key.
    """

    def __init__(self, reason: str) -> None:
        self.reason = reason


_warned_paths: set = set()


def _data_home() -> Path:
    """Trust-anchor base: the XDG data layout under the passwd-derived
    home. ``$HOME`` and ``$XDG_DATA_HOME`` are deliberately ignored —
    both are in ``SAFE_ENV_ALLOWLIST`` (ordinary tools need them), so
    an env-steered base would let any composed invocation relocate the
    MAC key to an attacker-writable directory (a known key forges
    provenance tokens). The passwd entry for the current euid is
    kernel-account truth that argv/env composition cannot move (same
    derivation as ``disable_consent._consents_dir``)."""
    return Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".local" / "share"


def _key_path() -> Path:
    return _data_home() / "raptor" / "telemetry-mac.key"


def _warn_once_suspect_key(path: Path, reason: str, remedy: str) -> None:
    key = str(path)
    if key in _warned_paths:
        logger.debug(
            "telemetry_mac: suspect key %s (%s)",
            sanitise_for_terminal(key), sanitise_for_terminal(reason),
        )
        return
    _warned_paths.add(key)
    logger.warning(
        "telemetry_mac: refusing key %s — %s. Telemetry provenance "
        "tokens will not mint or verify (triage demotes to legacy/"
        "unverified handling) until this is fixed: %s",
        sanitise_for_terminal(key), sanitise_for_terminal(reason),
        sanitise_for_terminal(remedy),
    )


def _key_metadata_problem(path: Path, st: os.stat_result):
    """Classify metadata consistently before and after reading key bytes."""
    # Ownership precedes shape: foreign objects are unattributable and
    # must never enter quarantine/re-key recovery, including FIFOs/dirs.
    if st.st_uid != os.geteuid():
        _warn_once_suspect_key(
            path,
            f"owned by uid={st.st_uid}, expected uid={os.geteuid()}",
            "investigate the foreign-owned key; restore your own "
            "0600 key file",
        )
        return _REFUSED
    if not stat.S_ISREG(st.st_mode):
        return _TamperedKey("not a regular file")
    if st.st_nlink > 1:
        return _TamperedKey(
            f"key has {st.st_nlink} hard links (expected one)")
    if st.st_mode & 0o077:
        return _TamperedKey(
            f"mode {stat.S_IMODE(st.st_mode):04o} grants "
            "group/other access (the creator writes 0600; nothing "
            "honest widens it)",
        )
    return None


def _read_existing_key(path: Path):
    """Read an EXISTING key with rowmac's fd-fstat discipline.

    Returns the raw bytes, ``None`` (absent, changed, or read failed), ``_REFUSED``
    (foreign-owned / unreadable — unattributable, never recovered),
    or a ``_TamperedKey`` (own-uid symlink, non-regular file, extra
    hard links, or group/other permission bits — states no honest writer
    produces; the caller quarantines and re-keys)."""
    try:
        # O_NONBLOCK lets fstat reject a FIFO without waiting for a
        # writer. It has no effect on regular-file reads.
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if getattr(exc, "errno", None) == errno.ELOOP:
            try:
                st = os.lstat(str(path))
                if st.st_uid == os.geteuid() and stat.S_ISLNK(st.st_mode):
                    return _TamperedKey("symlink planted at the key path")
            except OSError:
                pass
        _warn_once_suspect_key(
            path, f"open refused ({exc})",
            "investigate how the object at the key path got there; a "
            "fresh key is created on the next stamp once it is removed",
        )
        return _REFUSED
    try:
        st = os.fstat(fd)
        problem = _key_metadata_problem(path, st)
        if problem is not None:
            return problem
        # A single os.read may return fewer bytes than requested
        # (network filesystems); a short read would land a healthy key
        # in the wrong-length refusal, so loop to EOF. The cap stays at
        # _KEY_LEN * 4 — genuinely oversized files still fail-close in
        # the caller's length check.
        chunks: list[bytes] = []
        remaining = _KEY_LEN * 4
        while remaining > 0:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        # The opened inode may have been replaced or exposed while reads
        # were in progress. Never mint from a known stale/unsafe snapshot.
        current = os.lstat(str(path))
        if (current.st_dev, current.st_ino) != (st.st_dev, st.st_ino):
            return None
        problem = _key_metadata_problem(path, current)
        if problem is not None:
            return problem
        if (current.st_size != st.st_size
                or current.st_mtime_ns != st.st_mtime_ns):
            return None
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            # A read-only close failure cannot invalidate recovered bytes
            # or replace a refusal/cancellation from the read itself.
            pass


def tamper_marker_path() -> Path:
    """The append-only tamper-event record kept BESIDE the key (same
    operator-owned data dir, outside every run directory). One JSON
    line per quarantine, so triage/operators can attribute a re-key:
    tokens minted under a quarantined key fail verification, and this
    marker is the loud explanation of why."""
    return _key_path().with_name("telemetry-mac.key.tamper.jsonl")


def _record_tamper_event(reason: str, quarantined_to: str) -> None:
    record = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "reason": reason,
        "quarantined_to": quarantined_to,
        "pid": os.getpid(),
    }
    # Each append resynchronises a predecessor left partial by an I/O
    # failure or interrupted writer, even across processes. Keep the
    # separator and record in one write; never retry partial fragments.
    line = "\n" + json.dumps(record, sort_keys=True) + "\n"
    try:
        fd = os.open(
            tamper_marker_path(),
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW
            | os.O_NONBLOCK,
            0o600,
        )
        write_failed = False
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(errno.EINVAL, "tamper marker is not a regular file")
            data = line.encode("utf-8")
            if os.write(fd, data) != len(data):
                # Do not retry fragments: concurrent appenders may have
                # already written another marker after this partial one.
                raise OSError(errno.EIO, "short tamper marker write")
        except BaseException:
            write_failed = True
            raise
        finally:
            try:
                os.close(fd)
            except OSError:
                # Cleanup must not replace a primary error or cancellation.
                if not write_failed:
                    raise
    except OSError:
        # The quarantine + WARNING already carry the event; a marker
        # write failure must not block the re-key.
        logger.warning(
            "telemetry_mac: could not append the key tamper marker "
            "(%s)", sanitise_for_terminal(str(tamper_marker_path())))


def tamper_events() -> list[dict]:
    """Parsed tamper-marker records, oldest first (forensics /
    triage). Best-effort: unparseable lines are skipped. Successfully
    parsed events survive a later read or descriptor-close failure.
    """
    events: list[dict] = []
    try:
        fd = os.open(
            tamper_marker_path(),
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
        )
        read_failed = False
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return []
            # Decode per line so one damaged UTF-8 record cannot hide
            # the intact records that follow it.
            with os.fdopen(fd, "rb", closefd=False) as fh:
                for line in fh:
                    try:
                        rec = json.loads(
                            line.decode("utf-8"), object_pairs_hook=_unique_evidence_object)
                    except (ValueError, RecursionError):
                        continue
                    if isinstance(rec, dict):
                        events.append(rec)
        except BaseException:
            read_failed = True
            raise
        finally:
            try:
                os.close(fd)
            except OSError:
                # Keep the original failure authoritative, including when
                # it must escape the outer best-effort OSError handler.
                if not read_failed:
                    raise
    except OSError:
        # Keep recovered history when a later read or close fails.
        # Returning [] here erased valid earlier tamper evidence.
        pass
    return events


def _quarantine_tampered_key(path: Path, reason: str) -> bool:
    """Move a tampered key object aside (evidence preserved), record
    the tamper marker, and warn LOUDLY. Returns True when the path is
    clear for re-keying."""
    dest = path.with_name(
        f"{path.name}.tampered-"
        f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-"
        f"{secrets.token_hex(4)}")
    try:
        os.rename(str(path), str(dest))
    except FileNotFoundError:
        # A concurrent detector already moved it — the path is clear.
        return True
    except OSError as exc:
        _warn_once_suspect_key(
            path, f"{reason}; quarantine failed ({exc})",
            "remove the object at the key path and investigate",
        )
        return False
    logger.warning(
        "telemetry_mac: KEY TAMPER — %s. The object was quarantined to "
        "%s and a fresh key will be created; telemetry stamped under "
        "the old key will FAIL verification (triage reads that as "
        "tampering, which is the honest verdict here). Investigate "
        "what reached %s.",
        sanitise_for_terminal(reason), sanitise_for_terminal(str(dest)),
        sanitise_for_terminal(str(path)),
    )
    _record_tamper_event(reason, dest.name)
    return True


def _load_or_create_key() -> bytes | None:
    """Read the key, lazily creating it (0700 dir, 0600 file, O_EXCL)
    if absent. A TAMPERED key (see _TamperedKey) is quarantined and
    replaced — with the event recorded — so a same-uid metadata flip
    cannot park provenance in ``key_usable()=False`` forever. Returns
    None when the key exists but is refused (foreign owner,
    unreadable) or when recovery is not possible."""
    path = _key_path()
    # Two passes with AT MOST ONE quarantine per call: the second pass
    # retries after an absent creation-race winner or a quarantine
    # (whether tamper was seen directly or during race read-back); a key
    # that is tampered AGAIN after this call's quarantine refuses —
    # the marker and warning already fired, no quarantine treadmill.
    _quarantined = False
    for _pass in range(2):
        data = _read_existing_key(path)
        if isinstance(data, _TamperedKey) or (
                isinstance(data, bytes) and len(data) > _KEY_LEN):
            # Over-length content can never be a concurrent creator's
            # partial _KEY_LEN write — same tamper class as the
            # metadata shapes.
            reason = (data.reason if isinstance(data, _TamperedKey)
                      else f"wrong length ({len(data)} bytes, expected "
                           f"{_KEY_LEN})")
            if _quarantined or not _quarantine_tampered_key(path, reason):
                return None
            _quarantined = True
            data = None  # quarantined — fall through to creation
        if data is _REFUSED:
            return None
        if data is not None and len(data) == _KEY_LEN:
            return data
        # data is None (no key yet) or SHORT (a concurrent creator may
        # be mid-write between its O_EXCL create and its write):
        # attempt creation — an absent file wins the O_EXCL, a
        # concurrent creator makes it fail FileExistsError, whose retry
        # loop below rides out the mid-write window instead of
        # mis-flagging a suspect key.
        from core.security.private_folder import ensure_private_folder
        ensure_private_folder(path.parent)
        key = secrets.token_bytes(_KEY_LEN)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600)
        except FileExistsError:
            # Lost the creation race — re-read the winner's key.
            # SHORT reads (0 <= len < _KEY_LEN) are RETRIED, not
            # aborted: the winner opens with O_EXCL and writes the key
            # in a second step, so the loser can legitimately observe
            # an empty or partial file mid-write — treating that as a
            # suspect wrong-length key aborted on the first iteration
            # and left the run unstamped (honest runs then triaged
            # toward tampered). A file still short after the full
            # retry budget is genuinely wrong-length stable content
            # and refuses then (quarantining it could split-brain a
            # slow winner). Tampered / over-length observations break
            # to the outer pass, which quarantines and re-keys.
            raced = None
            for _ in range(20):
                raced = _read_existing_key(path)
                if raced is _REFUSED:
                    return None
                if isinstance(raced, _TamperedKey):
                    break
                if raced is not None and len(raced) == _KEY_LEN:
                    return raced
                if raced is not None and len(raced) > _KEY_LEN:
                    break
                time.sleep(0.01)
            if isinstance(raced, _TamperedKey) or (
                    isinstance(raced, bytes) and len(raced) > _KEY_LEN):
                continue  # outer pass quarantines + re-keys
            if raced is None:
                # A failed creator can remove its incomplete key while we
                # wait. Restart only for actual absence: None also represents
                # host read errors, whose existing retry budget is exhausted.
                try:
                    path.lstat()
                except FileNotFoundError:
                    continue  # bounded outer pass retries exclusive creation
                except OSError:
                    pass
                return None
            if raced is not None:
                _warn_once_suspect_key(
                    path,
                    f"wrong length ({len(raced)} bytes, expected "
                    f"{_KEY_LEN}) after the creation-race retry budget",
                    "remove the suspect key and investigate; a fresh "
                    "key is created on the next stamp",
                )
            return None
        write_failed = False
        try:
            remaining = memoryview(key)
            while remaining:
                written = os.write(fd, remaining)
                if written <= 0:
                    raise OSError(errno.EIO, "telemetry key write made no progress")
                remaining = remaining[written:]
        except BaseException:
            write_failed = True
            # Only this call writes this exclusively created descriptor.
            # A short key cannot have been used for signing, so remove our
            # failed creation and let a later call retry. A complete key
            # may already be in use by another reader and must survive.
            try:
                owned = os.fstat(fd)
                current = path.lstat()
                if (owned.st_size < _KEY_LEN
                        and (owned.st_dev, owned.st_ino)
                        == (current.st_dev, current.st_ino)):
                    path.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                # Raw tracebacks can render native paths and error controls.
                logger.warning(
                    "telemetry_mac: incomplete key cleanup failed: %s: %s",
                    sanitise_for_terminal(type(exc).__name__, max_len=64),
                    sanitise_exception_message(exc),
                )
            raise
        finally:
            try:
                os.close(fd)
            except OSError as exc:
                if not write_failed:
                    raise
                logger.warning(
                    "telemetry_mac: key descriptor cleanup failed: %s: %s",
                    sanitise_for_terminal(type(exc).__name__, max_len=64),
                    sanitise_exception_message(exc),
                )
        # Creation is not publication: the pathname, bytes or permissions
        # may have changed during write/close. Reuse the same bounded,
        # no-follow validation as an existing key before returning material
        # that callers expect to verify against this path. Refuse a changed
        # snapshot; a later call retains the normal recovery policy.
        if _read_existing_key(path) != key:
            logger.warning(
                "telemetry_mac: newly created key failed publication "
                "verification under %s", sanitise_for_terminal(str(path)),
            )
            return None
        return key
    return None


def _canonical(fields: Mapping[str, object]) -> bytes:
    """Injective canonical encoding — key-sorted, length-prefixed —
    identical construction to rowmac's for valid UTF-8 metadata.

    Surrogatepass also represents POSIX surrogateescaped filenames and
    literal JSON surrogates injectively. Existing UTF-8 field bytes stay
    unchanged; surrogate pairs remain distinct from Unicode scalars.
    """
    items = sorted((str(k), str(v)) for k, v in fields.items())
    out = bytearray()
    out += len(items).to_bytes(4, "big")
    for key, value in items:
        for part in (key.encode("utf-8", errors="surrogatepass"),
                     value.encode("utf-8", errors="surrogatepass")):
            out += len(part).to_bytes(4, "big")
            out += part
    return bytes(out)


def key_usable() -> bool:
    """Whether this install can mint/verify tokens at all.

    Triage uses it to attribute unverifiable telemetry correctly:
    unstamped artefacts under a USABLE key mean the writer chose not
    to stamp — target-rewrite territory, fail toward tampering. An
    UNUSABLE key (foreign-owned, unreadable, unwritable data dir,
    stable short content) is an operator-side condition that makes
    verification impossible for every artefact, honest or not —
    misreading that as a target attack turns a host misconfiguration
    into permanent suspicious verdicts. TAMPERED keys (permission
    flips, planted symlinks, over-length content) do NOT land here:
    they are quarantined and re-keyed inside ``_load_or_create_key``,
    so this returns True and the old key's tokens fail verification
    instead — fail toward tampering, not toward legacy acceptance."""
    try:
        return bool(_load_or_create_key())
    except OSError:
        return False


def mint(fields: Mapping[str, object]) -> str | None:
    """Hex HMAC-SHA256 token over the decision *fields*, or None when
    no usable key is available (unusable key file, unwritable data
    dir). Writers treat None as "persist unstamped" — the legacy
    shape triage already handles."""
    if "kind" not in fields:
        msg = "telemetry_mac.mint: fields must carry 'kind'"
        raise ValueError(msg)
    try:
        key = _load_or_create_key()
    except OSError:
        return None
    if not key:
        return None
    return hmac.new(key, _canonical(fields), hashlib.sha256).hexdigest()



def prepare_signer() -> Callable[[Mapping[str, object]], str | None]:
    """Capture the existing signing key before a trusted lifecycle fork.

    The returned writer does no configuration/key-file access or logging.
    It is for the outside job watcher, never for payload inheritance. Its
    tokens use exactly the existing purpose-separated canonical encoding.
    """
    try:
        key = _load_or_create_key()
    except OSError:
        key = None
    canonical, digest, new = _canonical, hashlib.sha256, hmac.new

    def sign(fields: Mapping[str, object]) -> str | None:
        if 'kind' not in fields:
            raise ValueError('telemetry signer: fields must carry kind')
        if not key:
            return None
        return new(key, canonical(fields), digest).hexdigest()
    return sign


def verify(fields: Mapping[str, object], token: str | None) -> bool:
    """Whether *token* is a valid MAC over *fields* under this
    install's key. Constant-time; never raises — any failure is the
    caller's demote path."""
    if not token:
        return False
    try:
        expected = mint(fields)
        if expected is None:
            return False
        return hmac.compare_digest(expected, str(token).strip().lower())
    except Exception:  # noqa: BLE001 — verification failure is the demote path, never an error
        return False


def run_binding(run_dir: Path | str) -> str:
    """Canonical per-run binding baked into every MAC field set.

    Without it, any token this install ever minted verifies in ANY
    run directory forever — a target that can read old run dirs can
    replay a validly-stamped artefact (a clean summary, an
    audit-degraded marker) into its own run and have it verify. The
    binding is the run directory's resolved basename: the VERIFIER
    recomputes it from the directory it is actually reading, so a
    replayed artefact carries the wrong run's binding and fails.
    Basename (not full path) so archived/moved runs keep verifying.
    Residual: run dirs are operator-created before the target runs,
    so the target cannot choose a colliding name; an attacker with
    write access ABOVE the run dir is outside the sandbox grant.
    """
    return Path(run_dir).resolve().name


def run_posture_fields(epoch: int, facts: str, run_dir: str) -> dict:
    """MAC fields for a session-ledger run-posture record
    (``core.project.sessions.ledger_record_posture``).

    The session registry root is env-derived — ``HOME`` and
    ``RAPTOR_REGISTRY_HOME`` both survive ``get_safe_env()``, a shared
    cross-language contract the bash consumers (bin/raptor, the
    coverage hook) rely on — so a same-UID process can point a posture
    READER at an attacker-stocked registry. A forged posture record is
    a both-directions anchor: it can RESTORE strict admission
    (key-hidden → pass) in a fresh-process triage. The MAC moves the
    trust decision to this install's pwd-derived key: a record grades
    evidence only when it verifies, and the verifier recomputes these
    fields from the directory it is actually asking about, so a record
    minted for one run and replayed under another path fails.

    ``facts`` is the exact space-free facts token as written on the
    line (never a re-serialisation — byte drift would break
    verification); ``run_dir`` is the FULL resolved path the record is
    keyed by, bound alongside the basename ``run_binding``.
    """
    return {
        "kind": "session-run-posture",
        "run": run_binding(run_dir),
        "epoch": str(epoch),
        "facts": facts,
        "run_dir": run_dir,
    }


def proxy_event_fields(event: Mapping[str, object], run: str) -> dict:
    """The exact proxy-event fields triage acts on, in MAC form.

    Kept in one place so the writer (context._persist_proxy_events)
    and the verifier (triage) can never drift: host + result feed
    host_recon_pattern, resolved_ip feeds resolved_ip_screened."""
    return {
        "kind": "proxy-event",
        "run": run,
        # Position in the run's event stream: per-line MACs alone
        # let a target delete incriminating STAMPED lines and leave
        # a fully-verifying file; the verifier checks the surviving
        # sequence for gaps and duplicates.
        "seq": str(event.get("seq", "")),
        "host": event.get("host") or "",
        "result": event.get("result") or "",
        "resolved_ip": event.get("resolved_ip") or "",
    }



def proxy_activity_fields(event: Mapping[str, object], run: str) -> dict:
    """Additional activity fields; leave existing triage tokens compatible."""
    fields = {key: event.get(key) for key in (
        'seq', 't', 'caller', 'host', 'port', 'result', 'resolved_ip',
        'bytes_c2u', 'bytes_u2c', 'duration')}
    encoded = json.dumps(fields, sort_keys=True, ensure_ascii=True, allow_nan=False)
    return {'kind': 'sandbox-proxy-activity', 'run': run,
            'sha256': hashlib.sha256(encoded.encode('ascii')).hexdigest()}


def allowed_activity_fields(records: list, run: str) -> dict:
    """Bind informational allowed operations without changing denial roles."""
    encoded = json.dumps(records, sort_keys=True, ensure_ascii=True, allow_nan=False)
    return {'kind': 'sandbox-allowed-policy-activity', 'run': run,
            'sha256': hashlib.sha256(encoded.encode('ascii')).hexdigest()}


def proxy_events_count_fields(
    count: object, flags: object, run: str,
) -> dict:
    """MAC fields for the proxy-events count sidecar
    (``proxy-events.count.json``).

    The per-line seq MACs make interior deletion detectable (gaps),
    but a SUFFIX truncation — or whole-file deletion — between
    persist batches left a contiguous-from-0 stream that fully
    verified. The writer therefore persists the authoritative
    written-line count (tracked in parent memory, never renumbered
    from the target-writable file) plus any writer-side tamper flags
    (``stream_truncated``, ``persist_open_failure``, ...) after every
    batch; the verifier cross-checks the surviving stream against it.
    ``flags`` join the MAC so a target that can rewrite the sidecar
    cannot strip them without breaking the token."""
    if isinstance(flags, str):
        flag_list = [flags] if flags else []
    else:
        flag_list = [str(f) for f in (flags or [])]  # type: ignore[attr-defined]
    return {
        "kind": "proxy-events-count",
        "run": run,
        "count": str(count),
        "flags": ",".join(sorted(flag_list)),
    }


def audit_degraded_fields(payload: Mapping[str, object], run: str) -> dict:
    """MAC fields for sandbox-audit-degraded.json. Triage's only use
    of the marker is the reason-bearing low-confidence caveat — but a
    target-planted marker would let a hostile run cast doubt on its
    own suspicious verdict, so the marker's provenance matters."""
    return {
        "kind": "audit-degraded",
        "run": run,
        "reason": payload.get("reason") or "",
        "instructions": payload.get("instructions") or "",
    }


def triage_report_fields(report_sha256: str, run: str) -> dict:
    """MAC fields for sandbox-triage.json itself. The lifecycle
    regenerates the report at run end, but downstream consumers (the
    deep-analysis pass, /review, project views) may read it later —
    and on a run with NO telemetry the lifecycle writes nothing, so a
    target-planted report would otherwise survive to be read.

    ``report_sha256`` covers the WHOLE canonical report (minus the
    token itself): consumers forward more than the verdict — the deep
    pass sends inputs and caveats to the model — so authenticating a
    subset would let a target rewrite the unauthenticated remainder
    of a validly-stamped report ("all these signals are known tool
    noise...") while verification still says verified."""
    return {
        "kind": "sandbox-triage",
        "run": run,
        "report_sha256": report_sha256,
    }


def triage_deep_fields(report_sha256: str, run: str) -> dict:
    """MAC fields for sandbox-triage-deep.json (the advisory LLM pass).

    Same construction as ``triage_report_fields``: the run binding
    stops cross-run replay of a validly-stamped deep report, and
    ``report_sha256`` covers the WHOLE canonical report minus the
    token — assessments text, model, overall_note and
    triage_report_integrity included — so none of it can be rewritten
    under a surviving token. The artifact is advisory-by-design
    (rules_verdict is restated, never recomputed), but an operator
    reads the assessment prose; its provenance must not be weaker
    than the report it annotates."""
    return {
        "kind": "sandbox-triage-deep",
        "run": run,
        "report_sha256": report_sha256,
    }


def summary_fields(total_denials: int, denials_sha256: str, run: str,
                   corrupt_lines: int = 0,
                   inode_mismatch: bool = False,
                   planted_object: str = "",
                   posture: "Mapping | None" = None,
                   floor_refusals: int = 0,
                   floor_refusals_sha256: str = "",
                   cli_sandbox_disabled: bool = False,
                   disable_consent: str = "",
                   evidence_write_failure: bool = False,
                   audit_capture_sha256: str = "") -> dict:
    """MAC fields for sandbox-summary.json: the denial payload is
    covered by its content hash, so a planted or edited summary fails
    verification even when the headline counters are preserved.

    ``evidence_write_failure`` binds known producer-side persistence loss
    when present; absent/False keeps older healthy-summary tokens compatible.

    ``corrupt_lines`` / ``inode_mismatch`` are the summariser's tamper
    flags (evidence rewritten in place / evidence file swapped). They
    join the MAC only when set so tokens minted before the flags
    existed keep verifying; binding them means a target that can edit
    the summary cannot strip the flags without breaking the token.

    ``posture`` is the summariser's key-exposure record (see
    ``core.sandbox.summary.record_run_posture``). Only the fact triage
    acts on — ``mac_key_hidden`` — is bound, and only when a posture
    was recorded, so pre-posture tokens keep verifying. Binding it
    means the field cannot be stripped or flipped on disk without
    breaking the token; note it is intentionally NOT a proof of
    posture (a target that could read the key can mint any posture),
    which is why in-lifecycle triage prefers the parent-memory copy."""
    fields = {
        "kind": "sandbox-summary",
        "run": run,
        "total_denials": total_denials,
        "denials_sha256": denials_sha256,
    }
    if audit_capture_sha256:
        # Join only when metadata exists, preserving pre-metadata tokens.
        fields["audit_capture_sha256"] = audit_capture_sha256
    if corrupt_lines:
        fields["corrupt_lines"] = int(corrupt_lines)
    if inode_mismatch:
        fields["inode_mismatch"] = True
    if evidence_write_failure:
        fields["evidence_write_failure"] = True
    if planted_object:
        fields["planted_object"] = str(planted_object)
    if posture is not None:
        fields["posture_mac_key_hidden"] = bool(
            posture.get("mac_key_hidden"))
    # Containment-floor refusal binding (join only when refusals were
    # recorded, so tokens minted before the field existed keep
    # verifying — same posture as the tamper flags above). Binding
    # the count + content hash means a target that can edit the
    # summary cannot strip or forge the "environment could not
    # execute this payload" record without breaking the token.
    if floor_refusals:
        fields["floor_refusals"] = int(floor_refusals)
        fields["floor_refusals_sha256"] = str(floor_refusals_sha256)
    # CLI-disable attribution binding (join only when the writer
    # recorded an accepted disable, so pre-existing tokens keep
    # verifying — same join posture as the fields above). Both halves
    # of the pair join together and the verifier recomputes each from
    # its own on-disk field, so stripping or rewriting EITHER the
    # cli_sandbox_disabled flag or the consent-source label breaks
    # the token — the "this run executed unsandboxed, admitted by
    # this consent source" record is all-or-nothing.
    if cli_sandbox_disabled or disable_consent:
        fields["cli_sandbox_disabled"] = bool(cli_sandbox_disabled)
        fields["disable_consent"] = str(disable_consent)
    return fields
