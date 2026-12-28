"""HMAC provenance for witness/feasibility evidence records.

The /validate pipeline persists evidence records inside
``findings.json`` — a document the LLM stage owns writes to in the
skill flow (and that ``--findings`` imports from arbitrary operator
files). Two record shapes in that document claim *mechanical*
provenance and drive verdict-tier decisions:

* ``finding["witness_execution"]`` — "a sandboxed harness executed a
  witness and observed this verdict" (consumers: Stage-E witness
  eligibility skip, ruling upgrades/rule-outs, /audit feedback's
  mechanical-disqualifier import).
* ``finding["feasibility"]`` with ``status == "analyzed"`` — "binary
  feasibility analysis ran and produced this verdict" (consumers:
  final_status mapping to ``exploitable``/``likely_exploitable``,
  scorecard TOOL_EVIDENCE back-prop).

Nothing in the document itself distinguishes records the mechanical
stages produced from records a prompt-injected LLM (or a hostile
findings file) wrote — so forged records were laundered into
operator-facing verdicts as if tool-produced. This module gives the
mechanical writers an unforgeable marker: they stamp each record with
an HMAC-SHA256 token over the exact fields consumers act on; consumers
verify and *demote* records that fail (strip the mechanical claim,
re-derive or re-execute — never an error).

Same trust story and key-handling discipline as
``core/sandbox/telemetry_mac.py`` (which in turn copies
``core/sage/rowmac.py``): the key lives OUTSIDE every LLM-writable and
sandbox-readable tree, symlinked / foreign-owned / group-readable key
files are refused rather than replaced, and verification failure is a
demote path, never an error.

Key
    ``$XDG_DATA_HOME/raptor/witness-mac.key`` (default
    ``~/.local/share/raptor/witness-mac.key``). Deliberately a
    SEPARATE key from rowmac's and telemetry's: per-purpose keys keep
    reset/rotation semantics scoped. No rotation: deleting the key
    makes existing tokens fail verification (records demote to
    LLM-tier and the mechanical stages re-derive), and new runs re-key
    lazily.

Run binding
    Every field set carries the run directory's resolved basename
    (the directory holding the ``findings.json`` the record lives in).
    Without it, any token this install ever minted would verify in ANY
    run directory forever — a hostile findings file could replay a
    validly-stamped record from an old run. The VERIFIER recomputes
    the binding from the directory it is actually reading, so a
    replayed record carries the wrong run's binding and fails
    (cross-run imports re-derive — the safe direction).

    The basename alone is forgeable by layout: any two directories
    sharing a basename verified interchangeably. The binding is
    therefore VERSIONED. New records are minted against
    ``<basename>#<per-run nonce>`` where the nonce lives in a
    ``.witness-binding`` file inside the run directory (created lazily
    at first stamp, 0600, O_EXCL) and travels with the directory on
    archive/move — the documented moved-runs-keep-verifying property
    holds as long as the directory moves whole. Records minted under
    the stronger binding carry ``provenance_binding: "run-nonce"``;
    the marker directs the verifier and cannot be stripped to demote
    the check (a v2 token never verifies against the v1 field set).
    Legacy records (no marker) keep verifying under the basename-only
    rule. The graded verifiers report which binding grade a record
    verified at so consumers can distinguish.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from collections.abc import Mapping
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any

from core.logging import get_logger
from core.run.finding_status import read_verdict
from core.security import mac_key
from core.security._journal_refusal import JournalProtectionRefused
from core.security._late_key import is_switched_off, prepare_optional_key, refuse_if_busy
from core.source.streams import owned_fd, preserving_stream_error
from core.status import normalize_status

logger = get_logger(__name__)

_KEY_LEN = 32

# Sentinel: a key file EXISTS but is unusable (symlink, foreign owner,
# group/other-readable). Distinct from "absent" — an unusable key must
# never be silently replaced and must never mint or verify.
_REFUSED = mac_key.REFUSED

_warned_paths: set = set()

#: Key under which the token is stored inside the stamped record.
PROVENANCE_KEY = "provenance"

_WITNESS_KIND = "witness-execution"
_FEASIBILITY_KIND = "feasibility-analysis"
_IRIS_KIND = "iris-tier1-refutation"
_SMT_KIND = "smt-path-feasibility"
_RULING_KIND = "ruling-confirmation"


def _key_path() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / "raptor" / "witness-mac.key"


def _warn_once_suspect_key(path: Path, reason: str, remedy: str) -> None:
    key = str(path)
    if key in _warned_paths:
        logger.debug("witness provenance: suspect key %s (%s)", path, reason)
        return
    _warned_paths.add(key)
    logger.warning(
        "witness provenance: refusing key %s — %s. Evidence provenance "
        "tokens will not mint or verify (consumers demote records to "
        "LLM-tier and re-derive) until this is fixed: %s",
        path, reason, remedy,
    )


def _read_existing_key(path: Path) -> bytes | mac_key.Refused | None:
    """Read an EXISTING key with the shared fd-fstat discipline
    (:func:`core.security.mac_key.read_existing_key`): refuse symlinks
    (O_NOFOLLOW + fstat on the opened inode), foreign owners, and any
    group/other permission bits."""
    return mac_key.read_existing_key(
        path, key_len=_KEY_LEN, warn=_warn_once_suspect_key)


_DEFAULT_READ_EXISTING_KEY = _read_existing_key

def _load_key_at_original_path(path: Path) -> bytes | None:
    """Use the original creator and preserve dynamic-reader identity dispatch."""
    return mac_key.load_or_create_key(
        path, key_len=_KEY_LEN, warn=_warn_once_suspect_key,
        read_existing=(None if _read_existing_key is _DEFAULT_READ_EXISTING_KEY
                       else _read_existing_key))


def _load_or_create_key() -> bytes | None:
    """Join original writer custody for the fixed witness-key purpose.

    Linux publication consumes only a genuine current retirement window;
    entering the material writer does not create that window. Selected
    verification and descriptor scopes cannot become ambient creators.
    Other platforms retain the original reader/creator route.
    """
    mac_key._require_explicit_original_descriptor_scope(None)
    if is_switched_off(_key_path()):
        return None
    import sys
    if sys.platform != "linux":
        return _load_key_at_original_path(_key_path())
    from core.coverage import journal_mac
    from core.security._journal_material_lock import JournalMaterialLockRefused
    from core.security.file_policy import FilePermissionRefused

    scope = journal_mac._verification_context_if_present()
    if scope is not None:
        scope._fail(mac_key.ExistingKeyRefused(
            "verification scope cannot create witness purpose keys"))
    material = journal_mac._JOURNAL_MATERIAL.get()
    if material is not None and material._journal_descriptor_scope is not None:
        material._fail(mac_key.ExistingKeyRefused(
            "ambient witness creator inside selected custody refused"))
    path = _key_path()
    data_home = path.parent.parent

    def load():
        if _key_path() != path:
            raise mac_key.ExistingKeyRefused(
                "witness key path changed before writer use")
        key = _load_key_at_original_path(path)
        if _key_path() != path:
            raise mac_key.ExistingKeyRefused(
                "witness key path changed during writer use")
        return key

    try:
        return journal_mac._when_lock_is_free(load, data_home)
    except (OSError, JournalMaterialLockRefused, FilePermissionRefused):
        return None


def _canonical(fields: Mapping[str, object]) -> bytes:
    """Injective canonical encoding — key-sorted, length-prefixed —
    identical construction to rowmac's / telemetry_mac's."""
    items = sorted((str(k), str(v)) for k, v in fields.items())
    out = bytearray()
    out += len(items).to_bytes(4, "big")
    for key, value in items:
        for part in (key.encode("utf-8"), value.encode("utf-8")):
            out += len(part).to_bytes(4, "big")
            out += part
    return bytes(out)


def prepare_for_run() -> bool:
    """Load the key before a run starts its first sandboxed child. With a key
    the launch guard cannot protect, the run goes on and evidence is unsigned."""
    return prepare_optional_key(
        _key_path(), _load_or_create_key, _warn_once_suspect_key)


def key_usable() -> bool:
    """Whether this install can mint/verify tokens at all."""
    try:
        return bool(_load_or_create_key())
    except OSError:
        return False


def mint(fields: Mapping[str, object]) -> str | None:
    """Hex HMAC-SHA256 token over the record *fields*, or None when no
    usable key is available. Writers treat None as "persist unstamped"
    — consumers then demote the record and re-derive."""
    if "kind" not in fields:
        msg = "witness provenance mint: fields must carry 'kind'"
        raise ValueError(msg)
    try:
        key = _load_or_create_key()
    except OSError:
        return None
    if not key:
        return None
    return hmac.new(key, _canonical(fields), hashlib.sha256).hexdigest()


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
    """Legacy (v1) per-run binding: the resolved basename of the
    directory holding the findings document. Basename (not full path)
    so archived/moved runs keep verifying. Records minted today use
    the nonced binding when a per-run nonce is available."""
    return Path(run_dir).resolve().name


# ── Versioned run binding ────────────────────────────────────────────
#
# The v1 basename binding lets any two directories sharing a basename
# verify each other's records (operator restores, attacker-influenced
# layouts). v2 adds a per-run random nonce persisted INSIDE the run
# directory (so archived/moved runs keep verifying) and a record-side
# marker that directs the verifier.

_BINDING_FILE = ".witness-binding"

#: Record key naming the binding grade the record was minted under.
BINDING_GRADE_KEY = "provenance_binding"

#: Binding grades, as reported by the graded verifiers.
#:
#: What each grade DOES and DOES NOT prove — consumers weighting
#: GRADE_RUN_NONCE above GRADE_BASENAME should know both rest on
#: same-user-readable material:
#:
#: * GRADE_RUN_NONCE defeats replay of stamped records ACROSS run
#:   directories (a record minted under run A's nonce never verifies
#:   in run B). It does NOT defeat directory staging by a same-user
#:   reader: verification recomputes the binding from the
#:   ``.witness-binding`` file INSIDE the directory under
#:   verification, so an actor who can read a donor run's nonce file
#:   can stage a directory (donor basename + copied nonce +
#:   selectively copied validly-stamped records) that verifies at
#:   this grade — a PARTIAL clone is indistinguishable from the
#:   documented whole-directory archive/move, and that equivalence is
#:   inherent to the portability property, not a defect a stronger
#:   nonce could remove.
#: * GRADE_BASENAME proves only that the record was minted by this
#:   install for a directory of the same resolved basename.
GRADE_RUN_NONCE = "run-nonce"
GRADE_BASENAME = "basename"

_NONCE_HEX_LEN = 32


def _valid_nonce(text: str) -> bool:
    return (
        len(text) == _NONCE_HEX_LEN
        and all(c in "0123456789abcdef" for c in text)
    )


def _read_run_nonce(run_dir: Path | str) -> str | None:
    """The run's persisted binding nonce, or None (absent/malformed).

    Gated read on the OPEN fd: the binding file lives in the
    directory UNDER VERIFICATION — exactly the surface a stager
    controls — so a planted FIFO must be refused (O_NONBLOCK +
    S_ISREG) instead of hanging every graded verifier, and the read
    is capped (a nonce is 32 hex characters; anything bigger is
    malformed by construction).
    """
    import stat as _stat_mod

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    adopted = False

    def close_nonce(value: int) -> None:
        try:
            os.close(value)
        except OSError:
            if adopted:
                raise

    try:
        fd = os.open(str(Path(run_dir) / _BINDING_FILE), flags)
    except OSError:
        return None
    try:
        with owned_fd(fd, close_fd=close_nonce):
            if not _stat_mod.S_ISREG(os.fstat(fd).st_mode):
                return None
            stream = os.fdopen(fd, "rb", closefd=False)
            adopted = True
            with preserving_stream_error(stream) as fh:
                raw = fh.read(_NONCE_HEX_LEN + 16)
    except OSError:
        return None
    try:
        text = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        return None
    return text if _valid_nonce(text) else None


def _load_or_create_run_nonce(run_dir: Path | str) -> str | None:
    """Read the run nonce, creating it (0600, O_EXCL) when absent.

    Returns None when no nonce can be established (unwritable or
    missing run dir, or an existing malformed binding file — which is
    never replaced): stamping then falls back to the v1 binding.
    """
    nonce = _read_run_nonce(run_dir)
    if nonce:
        return nonce
    path = Path(run_dir) / _BINDING_FILE
    if path.exists():
        return None  # malformed existing file: refuse, never clobber
    new = secrets.token_hex(_NONCE_HEX_LEN // 2)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return _read_run_nonce(run_dir)  # lost the creation race
    except OSError:
        return None
    with owned_fd(fd, close_fd=os.close):
        os.write(fd, new.encode("utf-8"))
    return new


def run_binding_nonced(run_dir: Path | str, nonce: str) -> str:
    """v2 binding value: basename + per-run nonce."""
    return f"{run_binding(run_dir)}#{nonce}"


def _binding_for_verify(
    record: Mapping[str, Any], run_dir: Path | str,
) -> tuple[str | None, str | None]:
    """(binding value, grade) the record's marker directs verification
    to, or (None, None) when the required nonce is unavailable.

    The marker cannot be stripped to demote the check: a token minted
    over the nonced binding never verifies against the basename-only
    field set, and vice versa.

    The nonce is read FROM the directory under verification (the
    archive/move portability property), so a fully STAGED directory —
    donor basename, copied nonce file, selectively copied stamped
    records — verifies at GRADE_RUN_NONCE for a same-user reader; see
    the partial-clone note at the grade constants before weighting
    the grade as more than cross-run replay defence.
    """
    if record.get(BINDING_GRADE_KEY) == GRADE_RUN_NONCE:
        nonce = _read_run_nonce(run_dir)
        if not nonce:
            return None, None
        return run_binding_nonced(run_dir, nonce), GRADE_RUN_NONCE
    return run_binding(run_dir), GRADE_BASENAME


# ---------------------------------------------------------------------------
# Record field sets — kept in one place so writers and verifiers can
# never drift on WHICH fields are authenticated.
# ---------------------------------------------------------------------------


def _finding_coords(finding: Mapping[str, Any]) -> dict:
    return {
        "id": str(finding.get("id") or finding.get("finding_id") or ""),
        "file": str(finding.get("file") or ""),
        "function": str(finding.get("function") or ""),
    }


def witness_execution_fields(
    finding: Mapping[str, Any],
    record: Mapping[str, Any],
    run_dir: Path | str,
    *,
    binding: str | None = None,
) -> dict:
    """The exact witness_execution fields consumers act on, in MAC form.

    ``verdict`` drives the eligibility skip, the ruling upgrade /
    rule-out, and the /audit feedback mechanical-disqualifier — so it
    is authenticated together with the finding coordinates the record
    claims to be about. ``binding`` overrides the run-binding value
    (the v2 nonced binding); default is the legacy basename binding."""
    return {
        "kind": _WITNESS_KIND,
        "run": binding if binding is not None else run_binding(run_dir),
        "verdict": str(record.get("verdict") or ""),
        **_finding_coords(finding),
    }


def feasibility_source_digest(feasibility: Mapping[str, Any]) -> str:
    """Canonical digest of the source-analysis content fields.

    ``chain_breaks`` / ``what_would_help`` drive the finalize-time
    verdict re-derivation (``_finalize_non_memory_findings``), so the
    stamp must bind them: a validly-stamped record whose content was
    swapped afterwards (both fields live in the file-/LLM-writable
    findings file) must not verify and then steer a derived verdict —
    forged non-empty ``chain_breaks`` map straight to the "unlikely"
    -> confirmed_blocked suppression tier."""
    from core.json.utils import dumps_canonical
    payload = dumps_canonical({
        "chain_breaks": feasibility.get("chain_breaks") or [],
        "what_would_help": feasibility.get("what_would_help") or [],
    })
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def feasibility_fields(
    finding: Mapping[str, Any],
    feasibility: Mapping[str, Any],
    run_dir: Path | str,
    *,
    binding: str | None = None,
) -> dict:
    """The exact feasibility fields consumers act on, in MAC form:
    ``status == "analyzed"`` asserts mechanical provenance,
    ``verdict`` is what maps to final_status / is_exploitable, and
    ``source_digest`` binds the source-analysis content the finalize
    re-derivation reads. Records stamped before the digest existed
    fail verification — fail closed: they demote to unverified and
    the re-derivation refuses them, never verifies wrongly."""
    return {
        "kind": _FEASIBILITY_KIND,
        "run": binding if binding is not None else run_binding(run_dir),
        "status": str(feasibility.get("status") or ""),
        "verdict": str(feasibility.get("verdict") or ""),
        "binary_path": str(feasibility.get("binary_path") or ""),
        "source_digest": feasibility_source_digest(feasibility),
        **_finding_coords(finding),
    }


def ruling_confirmation_fields(
    finding: Mapping[str, Any],
    ruling: Mapping[str, Any],
    run_dir: Path | str,
    *,
    binding: str | None = None,
) -> dict:
    """The exact ruling fields consumers act on, in MAC form.

    Plain ``confirmed`` is the LLM-tier runtime verdict — no
    mechanical record anchors it by design — so the stamp binds the
    TRUSTED ACT instead: the pipeline chokepoint that accepted the
    ruling (the Stage D merge, the orchestrator's sanity pass, the
    witness stage's upgrade). ``status`` is the claim itself and
    ``reason`` is the operator-facing justification prose; both are
    authenticated together with the finding coordinates so a stamped
    ruling cannot be spliced onto another finding or have its claim
    or justification rewritten in the file-writable findings
    artifact. ``vuln_type`` and ``cwe`` are bound for the same reason
    the manual-override MAC binds them: they classify WHAT was
    confirmed, and reach report prose, SARIF rows and harvest records
    under the surviving Confirmed — a post-stamp rewrite must demote,
    not re-label the confirmation. Records stamped before either
    classifier joined the field set fail verification and demote to
    ``confirmed_unverified`` — fail closed, re-earnable by the next
    pipeline run (the ``feasibility_fields`` digest precedent)."""
    return {
        "kind": _RULING_KIND,
        "run": binding if binding is not None else run_binding(run_dir),
        "status": str(ruling.get("status") or ""),
        "reason": str(ruling.get("reason") or ""),
        "vuln_type": str(finding.get("vuln_type") or ""),
        "cwe": str(finding.get("cwe") or ""),
        **_finding_coords(finding),
    }


def iris_refutation_fields(
    row: Mapping[str, Any],
    run_dir: Path | str,
) -> dict:
    """The exact disproven.json row fields consumers act on, in MAC
    form. ``lesson == "iris_tier1_refuted"`` is what /audit feedback's
    mechanical-disqualifier keys on, and ``finding`` names the finding
    it refutes — both authenticated together with the run binding so a
    forged or replayed row carries no mechanical weight."""
    return {
        "kind": _IRIS_KIND,
        "run": run_binding(run_dir),
        "finding": str(row.get("finding") or ""),
        "lesson": str(row.get("lesson") or ""),
    }


def smt_conditions_hash(conditions: Any) -> str:
    """Canonical hash of an attack path's ``path_conditions``.

    Single source of truth shared by the sweep writer (which stores it
    in the record and inside the MAC) and the verifier (which
    recomputes it from the path's OWN conditions). The MAC binds
    ``(run, finding, feasible, conditions_hash)`` but two paths of the
    same finding are otherwise indistinguishable to it — without the
    verifier-side equality check, a genuinely-stamped
    ``feasible: false`` record copied onto a sibling path the solver
    ruled SAT would verify there. The recomputed hash ties each record
    to the exact condition set it ruled on."""
    if not isinstance(conditions, list) or not conditions:
        # No conditions → the sweep never produced a record for this
        # path; any record present is foreign. A non-matchable
        # sentinel (not a hex digest) guarantees inequality.
        return "<no-conditions>"
    import json as _json
    try:
        payload = _json.dumps(conditions, sort_keys=True, default=str)
    except (TypeError, ValueError):
        payload = repr(conditions)
    # Full digest, deliberately: this equality is the verifier's
    # suppression-direction path binding, and BOTH condition sets in
    # a transplant are attacker-influenceable (path_conditions are
    # LLM-extracted over a hostile target). A truncated 64-bit prefix
    # left a ~2^32-work offline birthday collision as the transplant
    # margin; 48 extra JSON bytes buy the full 256-bit margin.
    # Records stamped under the old truncated form fail the equality
    # against a full recompute — fail CLOSED: the refutation demotes
    # to unverified, never verifies wrongly.
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def smt_feasibility_fields(
    path: Mapping[str, Any],
    record: Mapping[str, Any],
    run_dir: Path | str,
) -> dict:
    """Authenticate a diagnostic query, including its assumed profile.

    Legacy stamps retain their historical verification shape. They identify
    solver-origin predicate observations, never source-refutation evidence.
    New scoped records additionally bind the profile used for cache identity.
    """
    fields = {
        "kind": _SMT_KIND,
        "run": run_binding(run_dir),
        "finding": str(
            path.get("finding_id") or path.get("finding") or ""),
        "feasible": str(record.get("feasible")),
        "conditions_hash": str(record.get("conditions_hash") or ""),
    }
    if record.get("oracle_scope") == "supplied-predicates":
        fields.update(oracle_scope="supplied-predicates",
                      profile=str(record.get("profile") or ""))
        # How the profile bound the verdict (pinned vs advisory) is
        # cache-trust-relevant: bind it so a record cannot be
        # relabelled advisory after stamping. Legacy records carry no
        # role and keep their historical shape.
        if record.get("profile_role") is not None:
            fields["profile_role"] = str(record["profile_role"])
    return fields


# ---------------------------------------------------------------------------
# Stamp / verify — the writer- and reader-facing API
# ---------------------------------------------------------------------------


def stamp_witness_execution(
    finding: Mapping[str, Any],
    record: dict,
    run_dir: Path | str,
) -> None:
    """Stamp a witness_execution *record* the mechanical stage just
    produced. No usable key → record stays unstamped (demote-on-read).
    Minted under the v2 nonced binding whenever a per-run nonce can be
    read/created; falls back to the v1 basename binding otherwise."""
    nonce = _load_or_create_run_nonce(run_dir)
    binding = run_binding_nonced(run_dir, nonce) if nonce else None
    token = mint(
        witness_execution_fields(finding, record, run_dir, binding=binding),
    )
    if token:
        record[PROVENANCE_KEY] = token
        if binding is not None:
            record[BINDING_GRADE_KEY] = GRADE_RUN_NONCE


def verify_witness_execution_graded(
    finding: Mapping[str, Any],
    run_dir: Path | str,
) -> str | None:
    """Binding grade the finding's witness_execution record verifies
    at (``GRADE_RUN_NONCE`` / ``GRADE_BASENAME``), or None when it
    does not verify. Consumers that must distinguish layout-forgeable
    basename bindings from nonce-bound records read the grade."""
    record = finding.get("witness_execution")
    if not isinstance(record, Mapping):
        return None
    binding, grade = _binding_for_verify(record, run_dir)
    if binding is None:
        return None
    ok = verify(
        witness_execution_fields(finding, record, run_dir, binding=binding),
        record.get(PROVENANCE_KEY),
    )
    return grade if ok else None


def verify_witness_execution(
    finding: Mapping[str, Any],
    run_dir: Path | str,
) -> bool:
    """Whether the finding's witness_execution record was produced by
    a mechanical stage of THIS install in THIS run directory."""
    return verify_witness_execution_graded(finding, run_dir) is not None


def stamp_feasibility(
    finding: Mapping[str, Any],
    feasibility: dict,
    run_dir: Path | str,
) -> None:
    """Stamp a feasibility record the mechanical stage just produced."""
    nonce = _load_or_create_run_nonce(run_dir)
    binding = run_binding_nonced(run_dir, nonce) if nonce else None
    token = mint(
        feasibility_fields(finding, feasibility, run_dir, binding=binding),
    )
    if token:
        feasibility[PROVENANCE_KEY] = token
        if binding is not None:
            feasibility[BINDING_GRADE_KEY] = GRADE_RUN_NONCE


def verify_feasibility_graded(
    finding: Mapping[str, Any],
    run_dir: Path | str,
) -> str | None:
    """Binding grade the finding's feasibility record verifies at,
    or None when it does not verify."""
    feasibility = finding.get("feasibility")
    if not isinstance(feasibility, Mapping):
        return None
    binding, grade = _binding_for_verify(feasibility, run_dir)
    if binding is None:
        return None
    ok = verify(
        feasibility_fields(finding, feasibility, run_dir, binding=binding),
        feasibility.get(PROVENANCE_KEY),
    )
    return grade if ok else None


def verify_feasibility(
    finding: Mapping[str, Any],
    run_dir: Path | str,
) -> bool:
    """Whether the finding's feasibility record was produced by a
    mechanical stage of THIS install in THIS run directory."""
    return verify_feasibility_graded(finding, run_dir) is not None


def stamp_ruling_confirmation(
    finding: Mapping[str, Any],
    ruling: dict,
    run_dir: Path | str,
) -> None:
    """Stamp a confirmed-tier ruling at the trusted chokepoint that
    just accepted it (Stage D merge / sanity pass / witness upgrade).
    No usable key → ruling stays unstamped (demote-on-read)."""
    nonce = _load_or_create_run_nonce(run_dir)
    binding = run_binding_nonced(run_dir, nonce) if nonce else None
    token = mint(
        ruling_confirmation_fields(finding, ruling, run_dir, binding=binding),
    )
    if token:
        ruling[PROVENANCE_KEY] = token
        if binding is not None:
            ruling[BINDING_GRADE_KEY] = GRADE_RUN_NONCE


def verify_ruling_confirmation(
    finding: Mapping[str, Any],
    run_dir: Path | str,
) -> bool:
    """Whether the finding's ruling was accepted by a trusted pipeline
    chokepoint of THIS install in THIS run directory."""
    ruling = finding.get("ruling")
    if not isinstance(ruling, Mapping):
        return False
    binding, _grade = _binding_for_verify(ruling, run_dir)
    if binding is None:
        return False
    return verify(
        ruling_confirmation_fields(finding, ruling, run_dir, binding=binding),
        ruling.get(PROVENANCE_KEY),
    )


def stamp_iris_refutation(row: dict, run_dir: Path | str) -> None:
    """Stamp a disproven.json row the IRIS Tier-1 gate just produced.
    No usable key → row stays unstamped (ignored-on-read)."""
    token = mint(iris_refutation_fields(row, run_dir))
    if token:
        row[PROVENANCE_KEY] = token


def verify_iris_refutation(
    row: Mapping[str, Any],
    run_dir: Path | str,
) -> bool:
    """Whether the disproven row was produced by the mechanical IRIS
    Tier-1 gate of THIS install in THIS run directory."""
    if not isinstance(row, Mapping):
        return False
    return verify(
        iris_refutation_fields(row, run_dir), row.get(PROVENANCE_KEY),
    )


def stamp_smt_feasibility(
    path: Mapping[str, Any],
    record: dict,
    run_dir: Path | str,
) -> None:
    """Stamp an ``smt_feasibility`` record the mechanical SMT sweep
    just produced for *path*."""
    token = mint(smt_feasibility_fields(path, record, run_dir))
    if token:
        record[PROVENANCE_KEY] = token


def verify_smt_feasibility(
    path: Mapping[str, Any],
    run_dir: Path | str,
) -> bool:
    """Whether the path's ``smt_feasibility`` record was produced by
    the mechanical SMT sweep of THIS install in THIS run directory
    FOR THIS PATH's condition set.

    The final clause is the path binding: the MAC covers the
    conditions hash the solver ruled on, and the path's own
    ``path_conditions`` must hash to that same value — a
    validly-stamped record copied from a sibling path of the same
    finding carries the donor path's hash and fails here."""
    record = path.get("smt_feasibility") if isinstance(path, Mapping) else None
    if not isinstance(record, Mapping):
        return False
    if not verify(
        smt_feasibility_fields(path, record, run_dir),
        record.get(PROVENANCE_KEY),
    ):
        return False
    if record.get("oracle_scope") == "supplied-predicates" and (
        record.get("profile") != (path.get("path_profile") or None)
    ):
        return False
    return (
        smt_conditions_hash(path.get("path_conditions"))
        == str(record.get("conditions_hash") or "")
    )


# ---------------------------------------------------------------------------
# Ingest sanitiser — the tier chokepoint consumers call on load
# ---------------------------------------------------------------------------

#: final_status values only a feasibility verdict may legitimately
#: produce (Stage E verdict mapping — orchestrator verdict_to_status /
#: validation-helper VERDICT_MAP).
FEASIBILITY_TIER_STATUSES = frozenset({
    "exploitable", "likely_exploitable",
    "confirmed_constrained", "confirmed_blocked",
})

#: Ruling statuses a trusted chokepoint legitimately stamps a
#: confirmation receipt onto: plain ``confirmed`` (Stage D merge /
#: sanity pass / witness upgrade) and the feasibility-tier family
#: (the witness upgrade keeps Stage D's stronger ``exploitable``
#: tier when it stamps). A verified receipt on any OTHER status
#: must never vouch for a confirm-direction claim beside it.
_RECEIPT_CONFIRM_STATUSES = frozenset({"confirmed"}) | FEASIBILITY_TIER_STATUSES

#: Runtime-grade plain-confirmation SPELLINGS the clamp below treats
#: identically. ``validated`` is the /agentic synonym: the display
#: layer renders it "Confirmed" (core/reporting/formatting.py), the
#: harvest counts it a hard confirmation (HARVEST_STATUSES), and the
#: schema glosses it "confirmed real vulnerability" — so an unclamped
#: ``validated`` is the plain-confirmed bypass spelled differently.
#: Trusted chokepoints never stamp it (receipts carry ``confirmed``
#: or a feasibility tier), so a receipt-less ``validated`` demotes to
#: the same quarantine tier.
_PLAIN_CONFIRM_STATUSES = frozenset({"confirmed", "validated"})

#: Statuses a trusted act can legitimately rule out with: the
#: disproven family. A finished /validate leaves these only behind a
#: mechanically verified refutation (witness execution with verdict
#: ``refuted``) — the stage-merge chokepoint quarantines every other
#: rule-out as ``ruled_out_unverified``.
RULE_OUT_STATUSES: frozenset[str] = frozenset({"ruled_out", "disproven"})

#: Terminal validated statuses — the verdicts a finished /validate can
#: legitimately leave on a finding, and the ONLY statuses that may
#: retire an attack path from ``coverage_residual``. Everything else
#: (``inconclusive``, the ``*_unverified`` quarantine tiers,
#: ``needs_witness``, …) means the path was NOT resolved and must stay
#: in the residual.
TERMINAL_VALIDATED_STATUSES: frozenset[str] = (
    _RECEIPT_CONFIRM_STATUSES | RULE_OUT_STATUSES
)

#: Feasibility verdicts whose Stage-F mapping (validation-helper
#: VERDICT_MAP / orchestrator verdict_to_status) reaches the
#: exploitable family — the only verdicts that legitimately derive
#: ``is_exploitable=True``. "likely" is the raw analyzer spelling;
#: the status normalisers rewrite only the Title-Case variant, so
#: both spellings appear in stamped records.
_EXPLOITABLE_VERDICTS = frozenset({
    "exploitable", "likely", "likely_exploitable",
})

#: Feasibility verdict → the tier status its Stage-F mapping
#: (validation-helper VERDICT_MAP / orchestrator verdict_to_status)
#: legitimately produces. A verified record supports ONLY its own
#: tier: a genuine "unlikely" record beside a claimed "exploitable"
#: is a borrowed receipt, not support. Verdicts absent here
#: (unknown / error) map to confirmed_unverified, which is not a
#: tier status — they support no tier claim.
_VERDICT_TIER_STATUS = {
    "exploitable": "exploitable",
    "likely": "likely_exploitable",
    "likely_exploitable": "likely_exploitable",
    "difficult": "confirmed_constrained",
    "unlikely": "confirmed_blocked",
}


def _strip_witness_claim(finding: dict) -> None:
    """Remove an unverified witness_execution record AND every ruling
    consequence it claims, restoring the finding to its pre-witness
    state so the stage re-executes (or, absent a witness stage, the
    claim simply carries no mechanical weight)."""
    finding.pop("witness_execution", None)
    ruling = finding.get("ruling")
    if not isinstance(ruling, dict):
        return
    witness_marker = str(ruling.get("witness") or "")
    has_marker = witness_marker.startswith("dark_verify:")
    # A bare ``disqualifier: witness_refuted`` with no marker is the
    # same forged-refutation shape spelled differently — consumers
    # (e.g. /audit feedback's mechanical-disqualifier) key on the
    # string alone, so it must roll back the same way.
    if not has_marker and ruling.get("disqualifier") != "witness_refuted":
        return
    if has_marker:
        ruling.pop("witness", None)
    if ruling.get("disqualifier") == "witness_refuted":
        # A forged refutation suppresses a real finding — roll the
        # ruling back entirely so later stages re-examine it.
        finding.pop("ruling", None)
        finding["status"] = "pending"
        finding.pop("final_status", None)
    elif ruling.get("status") in ("confirmed", "exploitable"):
        # A forged confirmation minted a runtime-grade ruling — drop
        # to the unverified quarantine tier.
        ruling["status"] = "confirmed_unverified"
        finding["status"] = "confirmed_unverified"
        if finding.get("final_status"):
            finding["final_status"] = "confirmed_unverified"


def sanitise_findings_evidence(
    findings_data: Mapping[str, Any] | None,
    run_dir: Path | str,
) -> dict:
    """Demote every mechanical-provenance claim in *findings_data*
    that this install's key did not stamp for *run_dir*.

    Mutates the findings in place. Returns
    ``{"witness_stripped": n, "feasibility_demoted": n,
    "final_status_demoted": n, "confirmation_demoted": n,
    "exploitable_demoted": n, "true_positive_demoted": n}`` so
    callers can log what was refused.
    Verified records are left untouched (including their ruling /
    final_status consequences); unverified ones lose the mechanical
    claim and keep only their LLM-tier content (source-analysis
    fields survive for re-derivation).
    """
    stats = {
        "witness_stripped": 0,
        "feasibility_demoted": 0,
        "final_status_demoted": 0,
        "confirmation_demoted": 0,
        "exploitable_demoted": 0,
        "true_positive_demoted": 0,
    }
    if not isinstance(findings_data, Mapping):
        return stats
    findings = findings_data.get("findings")
    if not isinstance(findings, list):
        return stats

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        record = finding.get("witness_execution")
        if record is not None:
            if not verify_witness_execution(finding, run_dir):
                _strip_witness_claim(finding)
                stats["witness_stripped"] += 1
            else:
                # Verified record: the ruling's witness marker AND its
                # disqualifier must agree with the authenticated
                # verdict — a marker or refutation string grafted onto
                # someone else's record is a forgery.
                ruling = finding.get("ruling")
                marker = (
                    str(ruling.get("witness") or "")
                    if isinstance(ruling, dict) else ""
                )
                disqualifier = (
                    ruling.get("disqualifier")
                    if isinstance(ruling, dict) else None
                )
                verdict = str(record.get("verdict") or "")
                if (
                    marker.startswith("dark_verify:")
                    and marker != f"dark_verify:{verdict}"
                ) or (
                    disqualifier == "witness_refuted"
                    and verdict != "refuted"
                ):
                    _strip_witness_claim(finding)
                    stats["witness_stripped"] += 1
        else:
            # No witness record at all, but a ruling claiming one —
            # via the dark_verify marker or the bare refutation
            # disqualifier string.
            ruling = finding.get("ruling")
            if isinstance(ruling, dict) and (
                str(ruling.get("witness") or "").startswith("dark_verify:")
                or ruling.get("disqualifier") == "witness_refuted"
            ):
                _strip_witness_claim(finding)
                stats["witness_stripped"] += 1

        feasibility = finding.get("feasibility")
        if (
            isinstance(feasibility, dict)
            and feasibility.get("status") == "analyzed"
            and not verify_feasibility(finding, run_dir)
        ):
            # Demote the mechanical claim; keep the LLM-tier source-
            # analysis fields (chain_breaks / what_would_help) visible
            # as prose. They carry no derivation authority: the
            # finalize re-derivation only derives (and stamps) a
            # verdict from content whose record verifies — see
            # feasibility_source_digest.
            feasibility["status"] = "pending"
            feasibility.pop("verdict", None)
            feasibility.pop("binary_analysis", None)
            feasibility.pop(PROVENANCE_KEY, None)
            feasibility.pop(BINDING_GRADE_KEY, None)
            stats["feasibility_demoted"] += 1

        # Verdict-tier clamp: exploitable-family final statuses are
        # only ever produced by mapping a feasibility verdict (Stage E
        # / validation-helper VERDICT_MAP / the E-5 skill table), so
        # they require a VERIFIED analyzed feasibility record WHOSE
        # OWN VERDICT maps to the claimed tier — any verified record
        # supporting any tier claim lets a forged "exploitable" ride
        # a genuine "unlikely" stamp. Claims are normalised BEFORE the
        # membership test (the display fallback title-cases anything,
        # so an unnormalised "EXPLOITABLE" renders identically to the
        # canonical value), and both string channels — final_status
        # AND top-level status — are clamped: each one reaches
        # get_display_status on its own. Unsupported claims are
        # quarantined until a mechanical stage re-derives them;
        # supported ones are rewritten to the canonical spelling.
        # ruling.status is the third claiming channel: the verdict
        # importers (/audit feedback, the validate bridge) read it
        # FIRST and grade the exploitable family as confirmed, so a
        # tier claim planted there alone would carry full verdict
        # authority without ever meeting this clamp.
        claimed_final = normalize_status(finding.get("final_status"))
        claimed_status = normalize_status(finding.get("status"))
        tier_ruling = finding.get("ruling")
        claimed_ruling = (
            normalize_status(tier_ruling.get("status"))
            if isinstance(tier_ruling, dict) else None
        )
        if (claimed_final in FEASIBILITY_TIER_STATUSES
                or claimed_status in FEASIBILITY_TIER_STATUSES
                or claimed_ruling in FEASIBILITY_TIER_STATUSES):
            feasibility = finding.get("feasibility")
            verified = (
                isinstance(feasibility, dict)
                and feasibility.get("status") == "analyzed"
                and verify_feasibility(finding, run_dir)
            )
            if verified:
                assert isinstance(feasibility, dict)
                verdict_tier = _VERDICT_TIER_STATUS.get(
                    str(feasibility.get("verdict") or "").strip().lower()
                )
            else:
                verdict_tier = None
            demoted = False
            if claimed_final in FEASIBILITY_TIER_STATUSES:
                if verdict_tier == claimed_final:
                    finding["final_status"] = claimed_final
                else:
                    finding["final_status"] = "confirmed_unverified"
                    demoted = True
            if claimed_status in FEASIBILITY_TIER_STATUSES:
                if verdict_tier == claimed_status:
                    finding["status"] = claimed_status
                else:
                    finding["status"] = "confirmed_unverified"
                    demoted = True
            if (claimed_ruling in FEASIBILITY_TIER_STATUSES
                    and isinstance(tier_ruling, dict)):
                # The witness upgrade stamps the exploitable-tier
                # ruling it accepts (Stage D already reached the
                # stronger tier), and the receipt MAC binds
                # ruling.status itself — so a verified receipt
                # vouches for this channel even where the feasibility
                # record was consumed separately. A receipt from a
                # different status cannot: verification recomputes
                # over the CURRENT status string.
                if verdict_tier == claimed_ruling or (
                        verify_ruling_confirmation(finding, run_dir)):
                    tier_ruling["status"] = claimed_ruling
                else:
                    tier_ruling["status"] = "confirmed_unverified"
                    demoted = True
            if demoted:
                stats["final_status_demoted"] += 1

        # Plain-"confirmed" clamp: the runtime-grade confirmation is
        # the LLM tier by design — no mechanical record anchors it —
        # so its authority binds to the TRUSTED ACT that accepted it:
        # a ruling-confirmation stamp minted at a pipeline chokepoint
        # (Stage D merge / sanity pass / witness upgrade), or a
        # verified confirming witness execution. status, final_status
        # and ruling.status each reach display, report and projection
        # consumers on their own, so every claiming channel is
        # clamped, and every plain-confirmation SPELLING with it
        # (``validated`` renders and harvests as Confirmed — see
        # _PLAIN_CONFIRM_STATUSES). Unsupported claims demote to
        # confirmed_unverified — the designed quarantine tier, still
        # witness-eligible, so a witness run is exactly what can
        # re-earn the confirmation.
        ruling = finding.get("ruling")
        ruling_status = (
            normalize_status(ruling.get("status"))
            if isinstance(ruling, dict) else None
        )
        claimed_final = normalize_status(finding.get("final_status"))
        claimed_status = normalize_status(finding.get("status"))
        if _PLAIN_CONFIRM_STATUSES & {claimed_final, claimed_status,
                                      ruling_status}:
            # Receipt support requires the stamped ruling to be
            # confirm-direction itself: verification recomputes over
            # the CURRENT ruling.status, so a verified receipt proves
            # that exact status was accepted at the trusted act — but
            # should a future chokepoint ever stamp a non-confirm
            # ruling, its receipt must not vouch for a "confirmed"
            # planted in the top-level channels beside it.
            supported = (
                ruling_status in _RECEIPT_CONFIRM_STATUSES
                and verify_ruling_confirmation(finding, run_dir)
            )
            if not supported:
                record = finding.get("witness_execution")
                supported = (
                    isinstance(record, Mapping)
                    and str(record.get("verdict") or "") == "confirmed"
                    and verify_witness_execution(finding, run_dir)
                )
            if not supported:
                demoted = False
                if claimed_final in _PLAIN_CONFIRM_STATUSES:
                    finding["final_status"] = "confirmed_unverified"
                    demoted = True
                if claimed_status in _PLAIN_CONFIRM_STATUSES:
                    finding["status"] = "confirmed_unverified"
                    demoted = True
                if (ruling_status in _PLAIN_CONFIRM_STATUSES
                        and isinstance(ruling, dict)):
                    ruling["status"] = "confirmed_unverified"
                    demoted = True
                if demoted:
                    stats["confirmation_demoted"] += 1

        # Boolean-verdict clamp — runs on EVERY finding, deliberately
        # NOT nested inside the final_status gate above:
        # get_display_status gives a truthy ``is_exploitable`` display
        # priority over every status string, so a forged True beside a
        # non-feasibility-tier final_status ("confirmed") rendered
        # Exploitable without ever meeting that gate. The boolean is
        # only legitimately derived (Stage F) from a verified analyzed
        # feasibility record whose verdict is in the exploitable
        # family — any other truthy claim is demoted here.
        #
        # Demote only a genuine True claim: an abstention is not a
        # positive claim to overwrite with a fabricated explicit
        # False. A junk shape is normalised to the explicit abstention
        # instead — this is a sanitisation chokepoint, and leaving
        # junk in place would hand downstream/external truthy readers
        # a value the tri-state accessor refuses.
        _claim = read_verdict(finding, "is_exploitable")
        # Shape check, never a value read: on abstention the key
        # holds either the explicit None (left alone) or a junk
        # shape (normalised); an absent key stays absent (its read
        # binds None, which the isinstance arm excludes). The bound
        # raw value is inspected only for its type — the spelling
        # the tri-state accessor itself uses — so it is never
        # truth-tested or identity-compared as a verdict.
        _stored = finding.get("is_exploitable")
        _junk = (
            _claim is None
            and not isinstance(_stored, (bool, type(None)))
        )
        if _claim is True or _junk:
            feasibility = finding.get("feasibility")
            supported = (
                isinstance(feasibility, dict)
                and feasibility.get("status") == "analyzed"
                and str(feasibility.get("verdict") or "")
                in _EXPLOITABLE_VERDICTS
                and verify_feasibility(finding, run_dir)
            )
            if not supported:
                finding["is_exploitable"] = False if _claim is True else None
                stats["exploitable_demoted"] += 1

        # Confirm-direction twin of the boolean clamp above:
        # get_finding_status maps a bare ``is_true_positive is True``
        # to "confirmed" AHEAD of every status string, so a forged
        # True beside a neutral status reached the projection
        # consumers (the tp-harvest chokepoint among them) without
        # ever spelling "confirmed" in a string channel the
        # plain-confirmed clamp sees. The boolean is the LLM's
        # receipt-less triage flag — the verdict importers were
        # declassified for exactly this reason — so a True claim
        # keeps mechanical confirm authority only beside the support
        # the plain-confirmed clamp accepts (confirm-direction
        # receipt / confirming witness) or a verified
        # exploitable-family feasibility record (a strictly stronger
        # verdict). Unsupported claims demote to the explicit
        # abstention (None), never to False: a fabricated False would
        # mint "false_positive" — the suppression direction — out of
        # thin air. Junk shapes normalise to the same abstention
        # (same rationale as the is_exploitable arm).
        _tp_claim = read_verdict(finding, "is_true_positive")
        _tp_stored = finding.get("is_true_positive")
        _tp_junk = (
            _tp_claim is None
            and not isinstance(_tp_stored, (bool, type(None)))
        )
        if _tp_claim is True or _tp_junk:
            tp_ruling = finding.get("ruling")
            tp_ruling_status = (
                normalize_status(tp_ruling.get("status"))
                if isinstance(tp_ruling, dict) else None
            )
            supported = (
                tp_ruling_status in _RECEIPT_CONFIRM_STATUSES
                and verify_ruling_confirmation(finding, run_dir)
            )
            if not supported:
                record = finding.get("witness_execution")
                supported = (
                    isinstance(record, Mapping)
                    and str(record.get("verdict") or "") == "confirmed"
                    and verify_witness_execution(finding, run_dir)
                )
            if not supported:
                feasibility = finding.get("feasibility")
                supported = (
                    isinstance(feasibility, dict)
                    and feasibility.get("status") == "analyzed"
                    and str(feasibility.get("verdict") or "")
                    in _EXPLOITABLE_VERDICTS
                    and verify_feasibility(finding, run_dir)
                )
            if not supported:
                finding["is_true_positive"] = None
                stats["true_positive_demoted"] += 1

    if any(stats.values()):
        logger.warning(
            "witness provenance: demoted unverified evidence claims "
            "(witness_execution stripped: %d, feasibility demoted: %d, "
            "final_status demoted: %d, confirmation demoted: %d, "
            "is_exploitable demoted: %d, is_true_positive demoted: %d) "
            "— records lacked a valid mechanical-provenance stamp for "
            "run %r",
            stats["witness_stripped"], stats["feasibility_demoted"],
            stats["final_status_demoted"], stats["confirmation_demoted"],
            stats["exploitable_demoted"], stats["true_positive_demoted"],
            run_binding(run_dir),
        )
    return stats


# ---------------------------------------------------------------------------
# tp-harvest manifest entries — emission provenance for the flywheel
# ---------------------------------------------------------------------------

_HARVEST_ENTRY_KIND = "tp-harvest-entry"


def harvest_entry_fields(
    harvest_id: str,
    record_sha256: str,
    run_dir: Path | str,
    *,
    binding: str | None = None,
) -> dict:
    """The harvest manifest-entry fields consumers act on, in MAC form.

    The tp-harvest output tree is run-dir-resident: an imported or
    pre-planted run dir can ship a self-consistent forged manifest
    entry (``action: "harvested"``, a record file, a matching
    ``record_sha256`` — the hash is attacker-computable) and have the
    harvest short-circuit past classification while consumers treat
    the forged record as an emitted confirmation. The stamp binds the
    emission ACT: this install's harvest, this run directory, this
    harvest_id, these record bytes. Mutable audit fields beside it
    (``last_seen_at``, the label pointers) stay unbound — they carry
    no verdict authority."""
    return {
        "kind": _HARVEST_ENTRY_KIND,
        "run": binding if binding is not None else run_binding(run_dir),
        "harvest_id": str(harvest_id),
        "record_sha256": str(record_sha256),
    }


def stamp_harvest_entry(
    entry: dict,
    harvest_id: str,
    run_dir: Path | str,
) -> None:
    """Stamp a manifest entry the harvest just emitted a record for.
    No usable key → entry stays unstamped (refused-on-read)."""
    nonce = _load_or_create_run_nonce(run_dir)
    binding = run_binding_nonced(run_dir, nonce) if nonce else None
    token = mint(harvest_entry_fields(
        harvest_id, str(entry.get("record_sha256") or ""), run_dir,
        binding=binding,
    ))
    if token:
        entry[PROVENANCE_KEY] = token
        if binding is not None:
            entry[BINDING_GRADE_KEY] = GRADE_RUN_NONCE


def verify_harvest_entry(
    entry: Mapping[str, Any] | None,
    harvest_id: str,
    run_dir: Path | str,
) -> bool:
    """Whether the manifest entry's record emission was performed by
    the harvest of THIS install in THIS run directory FOR THIS
    harvest_id and record content."""
    if not isinstance(entry, Mapping):
        return False
    binding, _grade = _binding_for_verify(entry, run_dir)
    if binding is None:
        return False
    return verify(
        harvest_entry_fields(
            harvest_id, str(entry.get("record_sha256") or ""), run_dir,
            binding=binding,
        ),
        entry.get(PROVENANCE_KEY),
    )


# ---------------------------------------------------------------------------
# Witness-store manifests — content-MAC provenance for collect_outcomes
# ---------------------------------------------------------------------------

_MANIFEST_KIND = "witness-manifest"


def manifest_content_sha256(manifest: Mapping[str, Any]) -> str:
    """SHA-256 over the canonical (key-sorted, compact) JSON of the
    manifest WITHOUT its provenance token — the exact content identity
    the token authenticates. Covering the whole record rather than a
    field subset means nothing in a validly-stamped manifest can be
    rewritten under a surviving token (same construction as
    ``triage_report_fields`` in core/sandbox/telemetry_mac)."""
    from core.json import dumps_canonical
    body = {str(k): manifest[k] for k in manifest if k != PROVENANCE_KEY}
    try:
        text = dumps_canonical(body)
    except (TypeError, ValueError):
        # Non-JSON-safe content can never match a writer-side hash
        # (writers serialise the manifest, so theirs was JSON-safe).
        return "<unhashable>"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def witness_manifest_fields(manifest_sha256: str) -> dict:
    """MAC fields for a WitnessStore manifest.

    Deliberately NO run binding: a witness asserts a
    location-independent fact ("these bytes produced this outcome on
    this target"), so replaying a GENUINE record into another store
    changes nothing a consumer acts on. The token defends AUTHORSHIP:
    verified-outcome records feed threat-status flips, threat ids are
    content-derived and attacker-predictable, and a disk-staging
    attacker must not be able to mint a record naming an exact
    threat id.
    """
    return {"kind": _MANIFEST_KIND, "manifest_sha256": manifest_sha256}


def require_key_for_run() -> None:
    """Load the key before a run launches anything, or raise with the reason.

    A key file with a second name, or in a folder others can open, is read by
    the loader but cannot be kept from a child, so every launch would refuse."""
    if key_usable() and not mac_key._NORMAL_DENIAL_FAILURE:
        return
    raise RuntimeError(
        f"the witness signing key cannot be used: {_key_path()}: " + (
            mac_key.launch_refusal_remedy()
            or "it must be a file with one name and mode 600 in a private folder (mode 700)"))


def require_recording_key() -> AbstractContextManager[None]:
    """Refuse a witness record beside a live launch, if its key is not in use yet.

    Sign or verify inside the block, so that no launch comes between.
    :func:`core.security._late_key.refuse_if_busy` states the one refusal. A
    record with an unusable key file is kept without a signature, as before."""
    return refuse_if_busy(_key_path())


def stamp_witness_manifest(manifest: dict) -> None:
    """Stamp a manifest dict the store is about to persist. No usable
    key → the manifest stays unstamped and consumers demote it to
    evidence-only weight (the pre-stamp behaviour)."""
    token = mint(witness_manifest_fields(manifest_content_sha256(manifest)))
    if token:
        manifest[PROVENANCE_KEY] = token


def verify_witness_manifest(manifest: Mapping[str, Any]) -> bool:
    """Whether *manifest* was written by a WitnessStore of THIS
    install. False for unstamped (legacy / foreign / attacker-staged)
    manifests and on any verification failure — the caller's demote
    path, never an error."""
    if not isinstance(manifest, Mapping):
        return False
    token = manifest.get(PROVENANCE_KEY)
    if not token:
        return False
    try:
        with require_recording_key():
            return verify(
                witness_manifest_fields(manifest_content_sha256(manifest)),
                str(token),
            )
    except mac_key.KeyBusyRefused as busy:
        logger.warning("witness record not checked, so treated as not verified: %s", busy)
        return False
    except (mac_key.ExistingKeyRefused, JournalProtectionRefused) as refused:
        logger.warning("witness record not verified, the key state is uncertain: %s", refused)
        return False


__all__ = [
    "BINDING_GRADE_KEY",
    "FEASIBILITY_TIER_STATUSES",
    "GRADE_BASENAME",
    "GRADE_RUN_NONCE",
    "PROVENANCE_KEY",
    "feasibility_fields",
    "harvest_entry_fields",
    "iris_refutation_fields",
    "key_usable",
    "manifest_content_sha256",
    "mint",
    "require_key_for_run",
    "require_recording_key",
    "ruling_confirmation_fields",
    "run_binding",
    "run_binding_nonced",
    "sanitise_findings_evidence",
    "smt_conditions_hash",
    "smt_feasibility_fields",
    "stamp_feasibility",
    "stamp_harvest_entry",
    "stamp_iris_refutation",
    "stamp_ruling_confirmation",
    "stamp_smt_feasibility",
    "stamp_witness_execution",
    "stamp_witness_manifest",
    "verify",
    "verify_feasibility",
    "verify_feasibility_graded",
    "verify_harvest_entry",
    "verify_iris_refutation",
    "verify_ruling_confirmation",
    "verify_smt_feasibility",
    "verify_witness_execution",
    "verify_witness_execution_graded",
    "verify_witness_manifest",
    "witness_execution_fields",
    "witness_manifest_fields",
]
