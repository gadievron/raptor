"""Authorship tokens for resume-state fields read back from run dirs.

Run output directories are writable by less-trusted code (sandboxed
children, the scanned target's own build steps), so resume-time reads
of ``.raptor-run.json`` / the pinned run config must not take
load-bearing fields at face value. Two resume-state surfaces are
stamped here at write time with an HMAC-SHA256 token under one shared
per-purpose key:

* the **worker-liveness record** (``tool_pid`` + ``tool_pid_start`` in
  the run metadata) — the resume double-drive guard's evidence. A
  planted long-lived pid read as trusted blocked resume forever; a
  planted self-pid rode the guard's own-process exemption.
* the **persisted cost cap** (``max_cost_usd`` in a pipeline's pinned
  run config) — a rewritten cap (``0``/huge) silently lifted the
  operator's budget on resume.
* the **incremental spend floor** (``spend_usd`` in
  ``spend-floor.json``) — the verifiable half of the resume budget's
  booked-spend evidence. The cap alone being stamped was asymmetric:
  destroying the (child-writable) spend evidence re-booked $0 against
  the verified cap on every kill/resume cycle, multiplying the
  operator's budget. A verified floor proves the evidence chain is
  intact; an unverified/absent one makes resume clamp its remaining
  budget to the conservative default.
* the **sealed run target** (``target_path`` in the run metadata) —
  the authoritative record of what the run was pointed at. Consumers
  grant it real authority: the one-target gate admits privileged
  project-store writes on it, target corroboration vets recovered
  paths against it, the archive-equivalence arm path-compares it, and
  the digest's fuzz census WALKS it host-side. Unstamped it was
  rewritable by anything holding the run-dir write grant.

All are resume-state integrity records with the same writer (the run
owner) and the same reader (the readback path), so they deliberately
share ONE key file — ``$XDG_DATA_HOME/raptor/resume-state-mac.key`` —
distinct per-``kind`` fields keep the token spaces from cross-
verifying. The key is never shared with any OTHER subsystem's key file
(:mod:`core.security.mac_key` doctrine) and lives outside every
LLM-writable and sandbox-readable tree. A verified token proves the
record was minted by code that could read that key file, nothing
stronger; key confidentiality is the trust anchor.

Both records bind to the ABSOLUTE run dir they are persisted under:

* Worker records: an unbound stamp over a long-lived pid was a
  portable artifact — copied into ANOTHER run's metadata it read as
  that run's live worker, a standing denial-of-resume for as long as
  the donor pid lived. Binding makes a cross-run copy verify False,
  which demotes it to the unverified posture (warn, never block).
  Legitimate run-dir moves (``/project adopt``) demote the same way:
  liveness then never blocks the next resume, and that resume's
  re-stamp binds the new location. Records minted before the binding
  existed verify through an unbound fallback that self-expires (see
  :func:`verify_worker_record`).
* Cost-cap records: a stamped "uncapped" config copied into another
  run would lift that run's budget, a durable grant. A moved run dir
  therefore verifies as unstamped and resumes under the reader's
  conservative default (``--max-cost`` on the resume invocation is
  the documented remedy).

Failure policy is demote-never-error: no usable key — or a run-dir
path that cannot be resolved at mint/verify time — → the state
persists unstamped (or verifies False), and readers degrade exactly
as they do for legacy pre-stamp records (liveness demotes to unverified-never-blocks; the
cost cap clamps to the conservative default). An unverified record
must never satisfy a trust-granting branch (the resume guard's
self-pid exemption, the legacy uncapped-cap mapping).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from core.logging import get_logger
from core.security import mac_key

logger = get_logger(__name__)

_KEY_LEN = 32

#: Metadata key under which the worker-record token is stored.
WORKER_PROVENANCE_KEY = "tool_pid_provenance"

#: Run-config key under which the cost-cap token is stored.
COST_CAP_PROVENANCE_KEY = "max_cost_usd_provenance"

#: Run-config key under which the CodeQL database paths' token is stored.
CODEQL_DBS_PROVENANCE_KEY = "codeql_db_paths_provenance"

#: Metadata key under which the sealed-target token is stored.
TARGET_PATH_PROVENANCE_KEY = "target_path_provenance"

#: Spend-floor payload key under which the floor token is stored.
SPEND_FLOOR_PROVENANCE_KEY = "spend_usd_provenance"

_WORKER_KIND = "run-worker-liveness"
_COST_CAP_KIND = "audit-resume-cost-cap"
_CODEQL_DBS_KIND = "audit-resume-codeql-databases"
_TARGET_KIND = "run-target-path"
_SPEND_FLOOR_KIND = "resume-spend-floor"

_warned_paths: set[str] = set()


def _key_path() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / "raptor" / "resume-state-mac.key"


def _warn_once_suspect_key(path: Path, reason: str, remedy: str) -> None:
    key = str(path)
    if key in _warned_paths:
        logger.debug(
            "resume-state provenance: suspect key %s (%s)", path, reason)
        return
    _warned_paths.add(key)
    logger.warning(
        "resume-state provenance: refusing key %s — %s. Resume-state "
        "records (worker liveness, persisted cost caps) will not mint "
        "or verify (readers degrade them to the unverified posture: "
        "liveness never blocks resume, cost caps clamp to the "
        "conservative default) until this is fixed: %s",
        path, reason, remedy,
    )


def _read_existing_key(path: Path) -> bytes | mac_key.Refused | None:
    """Read an EXISTING key with the shared fd-fstat discipline
    (:func:`core.security.mac_key.read_existing_key`)."""
    return mac_key.read_existing_key(
        path, key_len=_KEY_LEN, warn=_warn_once_suspect_key)


_DEFAULT_READ_EXISTING_KEY = _read_existing_key


def _legacy_load_or_create_key() -> bytes | None:
    """Read the key, lazily creating it (0700 dir, 0600 file, O_EXCL)
    if absent — the shared hardened discipline in
    :func:`core.security.mac_key.load_or_create_key`. Returns None
    when a key file exists but is unusable — the suspect key is never
    used, never replaced.

    A key registered before a launch is excluded from every child, so the
    shared reader takes it directly and signing works after launches too.
    Any other key, and any replaced reader, keeps the custom-reader check."""
    path = _key_path()
    direct = _read_existing_key is _DEFAULT_READ_EXISTING_KEY and _is_registered(path)
    return mac_key.load_or_create_key(
        path, key_len=_KEY_LEN, warn=_warn_once_suspect_key,
        read_existing=None if direct else _read_existing_key)


def _is_registered(path: Path) -> bool:
    """Whether the launch guard already excludes the key file at *path*.

    Only chooses the reader; the guard checks the file it opens again.
    """
    try:
        found = os.stat(path, follow_symlinks=False)
    except OSError:
        return False
    return mac_key._retained_fd_identity(found) in mac_key._NORMAL_DENIAL_RECORDS


def _load_or_create_key() -> bytes | None:
    """Original ambient creator joins the Linux material-writer protocol.

    This adds stable sidecar I/O on Linux; it does not migrate or replace
    keys, select a custom root, or authorize ambient creation in strict
    selected custody. Non-Linux retains the original creator route.
    """
    mac_key._require_explicit_original_descriptor_scope(None)
    import sys
    if sys.platform != "linux":
        return _legacy_load_or_create_key()
    from core.coverage import journal_mac
    from core.security._journal_material_lock import (
        JournalMaterialLockRefused, warn_refused_folder,
    )
    from core.security.file_policy import FilePermissionRefused
    scope = journal_mac._verification_context_if_present()
    if scope is not None:
        scope._fail(mac_key.ExistingKeyRefused("verification scope cannot create purpose keys"))
    material = journal_mac._JOURNAL_MATERIAL.get()
    if material is not None and material._journal_descriptor_scope is not None:
        material._fail(mac_key.ExistingKeyRefused("ambient purpose creator inside selected custody refused"))
    key_path = _key_path()
    data_home = key_path.parent.parent
    try:
        with journal_mac._journal_material_use(data_home, writer=True):
            if _key_path() != key_path:
                raise mac_key.ExistingKeyRefused("purpose key path changed before writer use")
            key = _legacy_load_or_create_key()
            if _key_path() != key_path:
                raise mac_key.ExistingKeyRefused("purpose key path changed during writer use")
            return key
    except (OSError, JournalMaterialLockRefused, FilePermissionRefused) as error:
        warn_refused_folder(error)
        return None



def key_usable() -> bool:
    """Whether this install can mint/verify resume-state tokens at all."""
    try:
        return bool(_load_or_create_key())
    except OSError:
        return False


def _canonical(fields: Mapping[str, object]) -> bytes:
    """Injective canonical encoding — key-sorted, length-prefixed —
    identical construction to witness/outcome-trail provenance's."""
    items = sorted((str(k), str(v)) for k, v in fields.items())
    out = bytearray()
    out += len(items).to_bytes(4, "big")
    for key, value in items:
        for part in (key.encode("utf-8"), value.encode("utf-8")):
            out += len(part).to_bytes(4, "big")
            out += part
    return bytes(out)


def _mint(fields: Mapping[str, object]) -> str | None:
    """Hex HMAC-SHA256 token over *fields*, or None when no usable key
    is available. Writers treat None as "persist unstamped" — readers
    then apply their unverified degrade."""
    try:
        key = _load_or_create_key()
    except OSError:
        return None
    if not key:
        return None
    return hmac.new(key, _canonical(fields), hashlib.sha256).hexdigest()


def _verify(fields: Mapping[str, object], token: object, *, original_record_out=None) -> bool:
    """Verify using existing material only; never mint or create a key.

    Ordinary callers retain best-effort Exception-to-False behaviour (including
    ordinary budget exceptions). Original record callers preserve required
    failures through their genuine owner instead of optional-target fallback.
    """
    def verify_existing():
        key = _verification_key(original_record_out)
        if not token or not isinstance(token, str):
            return False
        if not isinstance(key, bytes) or len(key) != _KEY_LEN:
            return False
        expected = hmac.new(key, _canonical(fields), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, token.strip().lower())

    if original_record_out is not None:
        owner, _scope, _path = _original_record_key_path(original_record_out)
        try:
            return verify_existing()
        except BaseException as error:
            owner._fail(error)
    if not token or not isinstance(token, str):
        return False
    try:
        return verify_existing()
    except Exception:  # noqa: BLE001 — legacy verification degrades on ordinary failure
        return False


# ── Worker-liveness records (run metadata) ───────────────────────────

def _worker_fields(
    record: Mapping[str, Any], out_dir: Path | None = None,
) -> dict[str, str]:
    # str() over the recorded values: the canonical encoding is over
    # strings, and a verify against on-disk JSON must reproduce the
    # mint-side encoding byte for byte (ints round-trip through JSON;
    # a tampered type lands on a different string and fails closed).
    fields = {
        "kind": _WORKER_KIND,
        "tool_pid": str(record.get("tool_pid", "")),
        "tool_pid_start": str(record.get("tool_pid_start", "")),
    }
    # out_dir=None is the LEGACY (pre-run-binding) encoding. It exists
    # only for verify_worker_record's fallback and must never gain a
    # writer: every mint goes through stamp_worker_record, which
    # requires the run dir.
    if out_dir is not None:
        fields["run_dir"] = str(Path(out_dir).resolve())
    return fields


def stamp_worker_record(record: dict[str, Any], out_dir: Path) -> None:
    """Stamp a metadata dict carrying ``tool_pid`` (and optionally
    ``tool_pid_start``) at write time, bound to *out_dir* — the run
    dir the metadata is persisted under. A record WITHOUT a worker
    pid — or one minted with no usable key — ends up with no token:
    readers treat it as unverified (liveness never blocks, never
    trusted as self)."""
    record.pop(WORKER_PROVENANCE_KEY, None)
    if record.get("tool_pid") is None:
        return
    try:
        token = _mint(_worker_fields(record, out_dir))
    except OSError:
        # Unresolvable run dir (e.g. a relative path with a vanished
        # cwd): persist unstamped — demote-never-error.
        return
    if token:
        record[WORKER_PROVENANCE_KEY] = token


def verify_worker_record(record: Mapping[str, Any], out_dir: Path) -> bool:
    """Whether *record*'s ``tool_pid``/``tool_pid_start`` pair was
    stamped by THIS install for THIS run dir. False for unstamped
    (legacy / foreign / attacker-staged) records, for a stamped record
    copied from another run dir, and on any verification failure — the
    caller's degrade path, never an error.

    Tokens minted before run binding existed carry no ``run_dir``
    field, so a failed run-bound check retries the legacy unbound
    encoding. That fallback window self-expires rather than needing a
    migration: a worker token is only load-bearing while its recorded
    (pid, starttime) is still live, no writer mints the unbound shape
    any more, and every resume re-stamps in the bound shape — so the
    pre-binding replay (copy a stamped long-lived pid into another
    run's metadata to deny its resume) dies with the last pre-upgrade
    worker process."""
    if not isinstance(record, Mapping):
        return False
    token = record.get(WORKER_PROVENANCE_KEY)
    if not token:
        return False
    try:
        if _verify(_worker_fields(record, out_dir), token):
            return True
    except OSError:
        # Unresolvable run dir: the bound check cannot be computed —
        # degrade, never error.
        return False
    if _verify(_worker_fields(record), token):
        # Visible on purpose: once no pre-upgrade worker is left, a
        # legacy match is a replayed pre-binding token.
        logger.info(
            "resume-state provenance: worker token for %s verified via "
            "the legacy unbound (pre-run-binding) encoding", out_dir,
        )
        return True
    return False


_unverified_reported_dirs: set[str] = set()
_unverified_reported_lock = threading.Lock()


def first_unverified_liveness_report(out_dir: Path | str) -> bool:
    """Whether this is the FIRST unverified-liveness report for
    *out_dir* in this process.

    Three guards apply the same demote rule to the same record — the
    advisory eligibility check, the reopen guard, and the in-lock gate
    in ``resume_run`` — so one resume invocation repeated the same
    five-line warning up to three times. Callers warn in full on the
    first report for a run dir and demote duplicates to debug; which
    guard warns depends on the entry path, so the dedup lives here,
    keyed by resolved run dir, rather than in any one of them.
    Per-process only, and permissive on failure: an unresolvable path
    reads as first every time (louder, never quieter)."""
    try:
        key = str(Path(out_dir).resolve())
    except OSError:
        return True
    with _unverified_reported_lock:
        if key in _unverified_reported_dirs:
            return False
        _unverified_reported_dirs.add(key)
        return True


# ── Persisted cost caps (pinned run configs) ─────────────────────────

def _cap_canonical(value: object) -> str:
    """Injective string form of a persisted cap value. ``repr(float)``
    round-trips exactly, so the verify side reproduces the mint side
    from the JSON-decoded value; non-numeric shapes encode their type
    and repr so distinct values can never share a canonical. A single
    shared sentinel would be a forgery seam: the resume reader coerces
    via ``float()``, which accepts numeric STRINGS, so a stamp minted
    over ``"5"`` must not verify for ``"999999"`` (no current writer
    persists strings — this pins the property against future ones)."""
    if value is None:
        return "none"
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return f"<non-numeric:{type(value).__name__}:{value!r}>"
    try:
        return repr(float(value))
    except OverflowError:
        return "<non-finite>"


def _cost_cap_fields(value: object, out_dir: Path) -> dict[str, str]:
    return {
        "kind": _COST_CAP_KIND,
        "max_cost_usd": _cap_canonical(value),
        "run_dir": str(Path(out_dir).resolve()),
    }


def stamp_cost_cap(config: dict[str, Any], out_dir: Path) -> None:
    """Stamp a run config's ``max_cost_usd`` (including an uncapped
    ``None`` — deleting the stamped key must not verify as a legacy
    uncapped run) before it is persisted under *out_dir*. No usable
    key → the config persists unstamped and resume applies the
    conservative-default clamp."""
    config.pop(COST_CAP_PROVENANCE_KEY, None)
    try:
        token = _mint(_cost_cap_fields(config.get("max_cost_usd"), out_dir))
    except OSError:
        # Unresolvable run dir: persist unstamped — the reader clamps
        # to the conservative default (demote-never-error).
        return
    if token:
        config[COST_CAP_PROVENANCE_KEY] = token


def verify_cost_cap(config: Mapping[str, Any], out_dir: Path) -> bool:
    """Whether *config*'s ``max_cost_usd`` was stamped for THIS run dir
    by THIS install. False for unstamped (legacy / foreign / tampered)
    configs and on any verification failure — the caller's clamp path,
    never an error."""
    if not isinstance(config, Mapping):
        return False
    token = config.get(COST_CAP_PROVENANCE_KEY)
    if not token:
        return False
    try:
        return _verify(
            _cost_cap_fields(config.get("max_cost_usd"), out_dir), token)
    except OSError:
        return False


# ── CodeQL database paths (run config) ───────────────────────────────

def _codeql_dbs_fields(config: Mapping[str, Any], out_dir: Path) -> dict[str, str]:
    return {
        "kind": _CODEQL_DBS_KIND,
        "paths": json.dumps([config.get("codeql_db_path"), config.get("codeql_db_paths")]),
        "run_dir": str(Path(out_dir).resolve()),
    }


def stamp_codeql_dbs(config: dict[str, Any], out_dir: Path) -> None:
    """Stamp the CodeQL database paths of a run config, bound to *out_dir*.

    They are found while the run is under way, so they are signed on their own.
    No usable key leaves them unsigned, and a resume then searches again."""
    config.pop(CODEQL_DBS_PROVENANCE_KEY, None)
    if not config.get("codeql_db_paths"):
        return
    try:
        token = _mint(_codeql_dbs_fields(config, out_dir))
    except Exception:  # noqa: BLE001 — also refused beside a running build
        return
    if token:
        config[CODEQL_DBS_PROVENANCE_KEY] = token


def verify_codeql_dbs(config: Mapping[str, Any], out_dir: Path) -> bool:
    """Whether the database paths in *config* were stamped for THIS run dir."""
    token = config.get(CODEQL_DBS_PROVENANCE_KEY) if isinstance(config, Mapping) else None
    if not token:
        return False
    try:
        return _verify(_codeql_dbs_fields(config, out_dir), token)
    except (OSError, TypeError, ValueError):
        return False


# ── Incremental spend floors (spend-floor.json) ──────────────────────

def _spend_floor_fields(value: object, out_dir: Path) -> dict[str, str]:
    # Same injective canonical as the cost cap: the verify side
    # reproduces the mint side from the JSON-decoded value.
    return {
        "kind": _SPEND_FLOOR_KIND,
        "spend_usd": _cap_canonical(value),
        "run_dir": str(Path(out_dir).resolve()),
    }


def stamp_spend_floor(payload: dict[str, Any], out_dir: Path) -> None:
    """Stamp a spend-floor payload's ``spend_usd`` (including a $0
    seed — the FLOOR is the verifiable half of the resume budget, and
    its ABSENCE must be distinguishable from "no spend yet") before it
    is persisted under *out_dir*. No usable key → the floor persists
    unstamped and resume applies its conservative clamp."""
    payload.pop(SPEND_FLOOR_PROVENANCE_KEY, None)
    try:
        token = _mint(_spend_floor_fields(payload.get("spend_usd"), out_dir))
    except OSError:
        # Unresolvable run dir: persist unstamped — demote-never-error.
        return
    if token:
        payload[SPEND_FLOOR_PROVENANCE_KEY] = token


def verify_spend_floor(payload: Mapping[str, Any], out_dir: Path) -> bool:
    """Whether *payload*'s ``spend_usd`` was stamped for THIS run dir
    by THIS install. False for unstamped (legacy / foreign / tampered)
    floors and on any verification failure — the caller's clamp path,
    never an error. Note the asymmetry with the VALUE's use: an
    unverified floor still COUNTS as booked spend (booking more is the
    refuse-to-spend fail direction); verification only gates whether
    resume may trust that the spend evidence chain is intact."""
    if not isinstance(payload, Mapping):
        return False
    token = payload.get(SPEND_FLOOR_PROVENANCE_KEY)
    if not token:
        return False
    try:
        return _verify(
            _spend_floor_fields(payload.get("spend_usd"), out_dir), token)
    except OSError:
        return False


# ── Sealed run targets (run metadata) ────────────────────────────────

def _target_fields(value: str, out_dir: Path) -> dict[str, str]:
    return {
        "kind": _TARGET_KIND,
        "target_path": value,
        "run_dir": str(Path(out_dir).resolve()),
    }


def stamp_target_path(record: dict[str, Any], out_dir: Path) -> None:
    """Stamp a metadata dict's sealed ``target_path`` at write time,
    bound to *out_dir* — the run dir the metadata is persisted under
    (a stamped target copied into another run's marker must not vouch
    there). A record WITHOUT a target — or one minted with no usable
    key — ends up with no token: readers treat the sealed target as
    unverified (legacy posture: warn / fail closed at trust-granting
    branches, never crash)."""
    record.pop(TARGET_PATH_PROVENANCE_KEY, None)
    value = record.get("target_path")
    if not isinstance(value, str) or not value:
        return
    try:
        token = _mint(_target_fields(value, out_dir))
    except OSError:
        # Unresolvable run dir: persist unstamped — demote-never-error.
        return
    if token:
        record[TARGET_PATH_PROVENANCE_KEY] = token


def verified_target_path(
    record: Mapping[str, Any], out_dir: Path, *, original_record_out=None,
) -> str | None:
    """The record's sealed ``target_path`` when its stamp verifies for
    THIS run dir under THIS install's key, else None — for unstamped
    (legacy pre-upgrade / foreign / attacker-rewritten) records, for a
    stamp copied from another run dir, and on any verification failure.
    Ordinary callers degrade to None. A selected original record scope
    preserves required failures and uses its independently retained root;
    it does not mint, repair or create resume-state key material."""
    if original_record_out is not None:
        owner, _scope, _path = _original_record_key_path(original_record_out)
        try:
            return _verified_target_path_body(record, out_dir, original_record_out)
        except BaseException as error:
            owner._fail(error)
    return _verified_target_path_body(record, out_dir, None)


__all__ = [
    "COST_CAP_PROVENANCE_KEY",
    "SPEND_FLOOR_PROVENANCE_KEY",
    "TARGET_PATH_PROVENANCE_KEY",
    "WORKER_PROVENANCE_KEY",
    "first_unverified_liveness_report",
    "key_usable",
    "stamp_cost_cap",
    "stamp_spend_floor",
    "stamp_target_path",
    "stamp_worker_record",
    "verified_target_path",
    "verify_cost_cap",
    "verify_spend_floor",
    "verify_worker_record",
]


def _original_record_key_path(original_record_out):
    """Locate this purpose's secret from the genuine active record owner.

    This is a private locator, not caller-supplied root authority. Input
    admission must separately exclude the actual resume-key object too.
    """
    from core.audit._record_input import _original_input_owner
    owner, scope = _original_input_owner(original_record_out)
    return owner, scope, owner._data_home / "raptor" / "resume-state-mac.key"


def _verification_key(original_record_out=None):
    if original_record_out is None:
        mac_key._require_explicit_original_descriptor_scope(None)
        return _read_existing_key(_key_path())
    from core.audit._record_input import _original_input_owner
    owner, scope, path = _original_record_key_path(original_record_out)
    try:
        key = mac_key.read_existing_key(
            path, key_len=_KEY_LEN, warn=lambda *_args: None,
            terminal_type=owner._budget_type, strict_io=True,
            probe_absence=True, descriptor_scope=scope, require_single_link=True)
        current, current_scope = _original_input_owner(original_record_out)
        if current is not owner or current_scope is not scope:
            raise mac_key.ExistingKeyRefused("original resume reader association changed")
        if key is mac_key.REFUSED or (key is not None and len(key) != _KEY_LEN):
            raise mac_key.ExistingKeyRefused("original resume verification key refused")
        return key
    except BaseException as error:
        owner._fail(error)


def _verified_target_path_body(record, out_dir, original_record_out):
    if not isinstance(record, Mapping):
        return None
    value = record.get("target_path")
    if not isinstance(value, str) or not value:
        return None
    token = record.get(TARGET_PATH_PROVENANCE_KEY)
    if not token:
        return None
    try:
        verified = (_verify(_target_fields(value, out_dir), token)
                    if original_record_out is None else _verify(
                        _target_fields(value, out_dir), token,
                        original_record_out=original_record_out))
        if verified:
            return value
    except OSError:
        if original_record_out is not None:
            raise
        return None
    return None

