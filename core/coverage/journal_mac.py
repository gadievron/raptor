"""HMAC provenance for review-journal rows.

Review-journal entries are the durable record the gap fold trusts: a
row whose ``verdict`` is conclusive and whose ``source_hash`` matches
the current source SUPPRESSES future review of that function (and,
when eligible, is imported as a $0 reused verdict). The journal lives
in run/project directories that are target-writable during runs and
restorable verbatim by ``/project import`` — and rows were plain
unauthenticated JSON, so a forged ``clean`` row silenced review of a
function forever.

Writers stamp each row at append time with an HMAC-SHA256 token over
the row's canonical JSON (token key excluded); the fold verifies
before granting a row ANY authority. Rows that do not verify —
unstamped (pre-MAC legacy, or forged) and tampered alike — earn no
fold credit and no verdict reuse: the function resurfaces as a gap
and re-earns on its next live review, which stamps. An earlier
tolerant-reader compromise let unstamped rows keep fold credit
behind the exact full-length source-hash gate, but that hash is
UNKEYED — computable by anything that can read the target tree — so
the gate could not distinguish an honest legacy row from a planted
one, and it was removed. The cost is a one-time re-review of
pre-MAC history; the safe direction. Same trust story and
key-handling discipline as ``core/witness/provenance.py`` /
``core/llm/scorecard/integrity.py``.

Key
    ``$XDG_DATA_HOME/raptor/journal-mac.key`` (default
    ``~/.local/share/raptor/journal-mac.key``). Deliberately its OWN
    key file — per-purpose keys keep reset/rotation semantics scoped.
    No rotation: deleting the key demotes every stamped row to the
    unstamped tier (no fold credit, no reuse — the covered functions
    resurface for re-review) and new appends re-key lazily.

The ``.audit-log.jsonl`` event log in the same directory carries one
row class with the same authority (resume review-suppression via
``get_reviewed_set``) and gets the same treatment through its own
domain prefix (:func:`mint_audit_log_row` /
:func:`verify_audit_log_row`): writers stamp every appended event,
and the resume reader lets a row suppress ONLY when its token
verifies — everything else in the log stays telemetry-tier and
tolerant. UNLIKE journal rows, audit-log tokens ARE run-bound: the
MAC covers the run dir's resolved-path identity
(:func:`audit_log_run_binding`), supplied implicitly by whichever
directory the verifier reads — a row copied verbatim from a sibling
run's log fails verification, because the audit-log lane has no
source-hash gate or fold to bound a replay the way the journal does
(a replayed clean row is NOT genuine history for another run's
resume set). Moving a run dir demotes its rows to unstamped —
re-review, the safe direction, same posture as cross-install.

No run binding for JOURNAL rows: they deliberately travel across
runs — the project index aggregates them and cross-run verdict reuse
is the feature. A replayed validly-stamped row is genuine history
for the exact source hash it names; staleness is bounded by the
fold's hash compare, not the MAC, and the reuse import demotes the
row's tool receipts to prior-claim context
(``journal:recall:<origin>``) rather than confirming evidence. The
one journal consumer that DOES grant a row run-attributed receipt
authority — the journal-derived graded export — therefore adds a
run-scope check on top of the MAC: ``run_id`` is covered by the
token, so a verified row's run attribution is authentic, and
receipts are honoured only when it names the consuming run
(legacy rows without attribution grandfather with a visible
marker). A byte-copied row still verifies as genuine INSTALL
history; it no longer passes as another run's own record.

Forward compatibility: verification round-trips the row through this
reader's dataclass, so a row written by a NEWER schema (additive
fields this reader doesn't know) — or stamped by another install's
key — reads as token-present-but-unverifiable. That is NOT treated
as a distinct security tier: whoever can edit a row can simply strip
its token and land in the unstamped tier anyway, so consumers demote
unverifiable rows to the same unstamped tier (no fold credit, no
verdict reuse — resurface for re-review) instead of dropping them
below it.

Canonicalisation generations. A token attests the row's canonical
byte form, and that form is a shipped artifact: the serializer pin
(``dumps_canonical``), the MAC message derivation, and the row-field
vocabulary the writer's schema could emit. Any of those changing
between mint and verify demotes every honest prior row at once — a
follow-on run then re-buys reviews that were already paid for (an
exhaustive audit run of a large C codebase lost 1,490 prior verdicts
to one such fold). Verification is therefore GENERATION-AWARE:

* every token carries its mint generation — generation 1 is the bare
  64-hex form every writer has ever emitted (absence of a prefix IS
  the gen-1 tag; ``g1:`` is deliberately not an accepted alias), and
  future generations mint ``g<N>:<hex>`` with the generation bound
  into the MAC message (:func:`_mac_message`), so a token can never
  be claimed across generations;
* a row verifies under the generation it was minted with, drawn from
  the CLOSED ladder ``_KNOWN_GENERATIONS`` — each rung an exact byte
  form this repo actually shipped, never a normalizing/fuzzy match.
  An unknown or malformed generation tag fails outright. The strict
  grammar is itself a deliberate fail-closed CHANGE: the
  pre-generation verifier normalised tokens with ``.strip().lower()``,
  so uppercase or whitespace-padded tokens DID verify before. No
  shipped writer ever emitted such a token — every mint is the bare
  lowercase ``hexdigest()`` — so no honest row is affected;
* verification success under a legacy generation grants the SAME
  authority as the current one (the whole point: schema churn must
  not forfeit verdicts), and the index merge re-stamps such rows at
  the current generation so the ladder's live population shrinks;
* a row that verifies under NO known generation demotes exactly as
  before (unstamped tier).

Within generation 1, TWO shipped byte forms exist and both are
enumerated: the reader-projection form (the dataclass round-trip
this module always verified — the only form available for entries
reconstructed programmatically) and the persisted-raw form (the
exact bytes every writer actually minted over, stashed by the
journal loader as :data:`RAW_FORM_ATTR`). The raw form is what keeps
a row verifiable when the live dataclass drifts — the incident
class: a version-skewed reader's round-trip drops a stamped field it
does not know, and projection-only verification then reads honest
rows as tampered. The raw form is bounded by the generation's FIELD
VOCABULARY (:data:`_GENERATION_VOCABULARY`): a row whose extra keys
fall outside the enumerated shipped vocabulary never verifies via
the raw form, preserving the covered-additive-field invariant — a
future writer's authority-bearing field must gate this reader's
authority grant, not slide past it (see
``test_covered_additive_field_demotes_to_tampered``).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import sys as _existing_sys
import threading as _existing_threading
import weakref as _existing_weakref
from contextlib import contextmanager as _existing_contextmanager
from contextvars import ContextVar as _ExistingContextVar
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING is True:
    from typing import NoReturn as NoReturn

from core.hash.text import try_sha256_ascii
from core.json.utils import dumps_canonical
from core.logging import get_logger
from core.security import _late_key, mac_key

logger = get_logger(__name__)

_KEY_LEN = 32

# Sentinel: a key file EXISTS but is unusable (symlink, foreign owner,
# group/other-readable). Distinct from "absent" — an unusable key must
# never be silently replaced and must never mint or verify.
_REFUSED = mac_key.REFUSED

_warned_paths: set = set()

# Row key holding the token. Popped before canonicalisation so the
# MAC covers everything else in the row.
TOKEN_KEY = "integrity"

#: Tri-state provenance of a loaded row.
ROW_VERIFIED = "verified"
ROW_TAMPERED = "tampered"
ROW_UNSTAMPED = "unstamped"

# --- Canonicalisation generations (see module docstring) -------------------

#: Generation new tokens are minted at. Gen 1 = bare 64-hex token,
#: legacy MAC message (domain + sha), the only form ever shipped.
#: Shared by ALL FOUR MAC domains (journal, audit-log, prep-cache,
#: coverage-row): a future bump to 2 starts minting ``g2:`` tokens on
#: every lane, not just the journal — version-skewed older readers of
#: the other lanes' artifacts would demote them too, so the
#: bump-owning change must account for all four lanes.
GENERATION_CURRENT = 1

# Ladder size limit — a churn-prone constant, rationale in BOTH
# directions (regression tests pin each):
#   too small  — a shipped generation falling off the ladder demotes
#                every honest row still carrying its token: the exact
#                mass-forfeiture this machinery exists to prevent.
#                The ladder must always hold generation 1 (rows from
#                before the tag existed) and GENERATION_CURRENT.
#   too large  — each rung is one more exact byte form a forger may
#                target and one more HMAC on every demote path (the
#                fold walks tens of thousands of rows), and a ladder
#                that keeps growing means generations are being
#                minted faster than the merge-time re-stamp retires
#                them. Bump this only together with a re-stamp story
#                for the oldest rung.
_GENERATION_LADDER_MAX = 4

#: CLOSED enumeration of canonicalisation generations this repo has
#: shipped. Never extended at runtime; adding a generation is a code
#: change that also defines its MAC message form and field
#: vocabulary below.
_KNOWN_GENERATIONS: frozenset[int] = frozenset({1})

#: Every retired journal-row field name (shipped in the dataclass,
#: later removed). Retired names STAY in the generation vocabulary —
#: historical rows carrying them keep verifying via the raw form —
#: and this set exists so the vocabulary lockstep test can prove the
#: vocabulary is exactly (current dataclass fields | retired names),
#: never an open-ended pattern.
RETIRED_ROW_FIELDS: frozenset[str] = frozenset()
#: Per-generation row-field vocabulary: the field names a writer at
#: that generation could stamp. A frozen LITERAL record independent
#: of the live dataclass — that independence is the point: the live
#: schema drifts, the shipped generation does not. The lockstep test
#: (test_journal_mac_generations) fails when the dataclass gains a
#: field that is not recorded here, so extending the schema is
#: always a deliberate vocabulary extension too.
_GENERATION_VOCABULARY: dict[int, frozenset[str]] = {
    1: frozenset({
        "body",
        "body_offload",
        "clean_basis",
        "confidence",
        "context_reduced",
        "cost_usd",
        "counter_hypothesis",
        "cross_entry_receipt",
        "cross_entry_rendered",
        "cwe",
        "domain_concepts_available",
        "domain_model_hash",
        "domain_slice_hash",
        "duration_s",
        "edge_callee",
        "edge_verdicts",
        "error_class",
        "evidence_tools",
        "file",
        "from_composition",
        "function",
        "function_qualified",
        "hypotheses",
        "integrity",
        "invariants_available",
        "lesson",
        "line_end",
        "line_start",
        "model",
        "prior_review",
        "producer",
        "provisional",
        "reading_list_items",
        "review_claims",
        "reused",
        "reused_from_run",
        "run_id",
        "run_path",
        "schema_version",
        "seed_provenance",
        "seed_rereview",
        "source_drifted",
        "source_hash",
        "strategies",
        "strategy_id",
        "study_receipts",
        "token_budget",
        "resolution_tools",
        "tools_dispatched",
        "tools_skipped",
        "ts",
        "validate_reason",
        "validate_verdict",
        "verdict",
        "verdict_rationale",
        "weaknesses",
    }),
}
#: Attribute the journal loader stashes on entries whose PERSISTED
#: row carries keys the local dataclass does not know: a
#: ``(sha256_hex, frozenset(extra_keys))`` pair over the raw
#: persisted row (token excluded). This is the raw-form ladder rung's
#: input — without it, verification of such a row could only use the
#: lossy dataclass projection and would read the honest row as
#: tampered. Never persisted (not a dataclass field; ``asdict`` and
#: ``replace`` both drop it), and it attests the AS-LOADED bytes: an
#: entry reconstructed or copied programmatically simply has no raw
#: form and verifies via the projection like before.
RAW_FORM_ATTR = "_journal_raw_form"
_HEX64 = re.compile(r"[0-9a-f]{64}")
def parse_token(token: object) -> tuple[int, str] | None:
    """``(generation, mac_hex)`` for a well-formed token, else None.

    Closed grammar: a bare LOWERCASE 64-hex string is a generation-1
    token (``g1:`` is NOT an accepted alias — one byte form per
    shipped token, no normalisation: uppercase hex, surrounding
    whitespace, and leading-zero generation digits are all
    malformed), and ``g<N>:<64-hex>`` with ASCII ``N >= 2`` (no
    leading zeros, at most 3 digits) is a generation-N token.
    Anything else is malformed and verifies nowhere. The
    no-normalisation rule is a deliberate fail-closed CHANGE from the
    pre-generation verifier (which ``.strip().lower()``-ed the token,
    so uppercase / padded variants used to verify); no shipped writer
    ever emitted a non-canonical token, so no honest row is affected.
    """
    if not isinstance(token, str):
        return None
    t = token
    if t.startswith("g"):
        head, sep, mac_hex = t.partition(":")
        digits = head[1:]
        if (
            sep
            and digits.isascii()
            and digits.isdigit()
            and len(digits) <= 3
            and not digits.startswith("0")
            and _HEX64.fullmatch(mac_hex)
        ):
            generation = int(digits)
            if generation >= 2:
                return generation, mac_hex
        return None
    if _HEX64.fullmatch(t):
        return 1, t
    return None


def token_generation(token: object) -> int | None:
    """The generation a well-formed token claims, else None."""
    parsed = parse_token(token)
    return parsed[0] if parsed else None


def _key_path() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / "raptor" / "journal-mac.key"


def _warn_once_suspect_key(path: Path, reason: str, remedy: str) -> None:
    key = str(path)
    if key in _warned_paths:
        logger.debug(f"journal integrity: suspect key {path} ({reason})")
        return
    _warned_paths.add(key)
    logger.warning(
        f"journal integrity: refusing key {path} — {reason}. Journal "
        f"rows will not mint or verify (stamped rows demote to the "
        f"unstamped tier: no fold credit, no verdict reuse — covered "
        f"functions resurface for re-review) until this is fixed: "
        f"{remedy}"
    )


def _read_existing_key(path: Path, *, terminal_type=None, strict_io=False, probe_absence=False, descriptor_scope=None, require_single_link=False) -> bytes | mac_key.Refused | None:
    """Read an EXISTING key with the shared fd-fstat discipline
    (:func:`core.security.mac_key.read_existing_key`): refuse symlinks
    (O_NOFOLLOW + fstat on the opened inode), foreign owners, and any
    group/other permission bits."""
    if terminal_type is None and not strict_io and not probe_absence and descriptor_scope is None and not require_single_link:
        return mac_key.read_existing_key(
            path, key_len=_KEY_LEN, warn=_warn_once_suspect_key)
    return mac_key.read_existing_key(
        path, key_len=_KEY_LEN, warn=_warn_once_suspect_key,
        terminal_type=terminal_type, strict_io=strict_io, probe_absence=probe_absence,
        descriptor_scope=descriptor_scope, require_single_link=require_single_link)


_DEFAULT_READ_EXISTING_KEY = _read_existing_key

def _legacy_load_or_create_key() -> bytes | None:
    """Read the key, lazily creating it (0700 dir, 0600 file, O_EXCL)
    if absent — the shared hardened discipline in
    :func:`core.security.mac_key.load_or_create_key`. Returns None
    when a key file exists but is unusable — the suspect key is never
    used, never replaced. The creation-race loser polls through the
    winner's create-to-write window instead of mis-flagging the
    mid-write key as suspect (which left the loser's rows unstamped —
    demoted to the no-reuse tier — under a false suspect-key
    warning)."""
    scope = _verification_context_if_present()
    if scope is not None:
        scope._fail(mac_key.ExistingKeyRefused("verification scope cannot load or create keys"))
    if _late_key.is_switched_off(_key_path()):
        return None
    return mac_key.load_or_create_key(
        _key_path(), key_len=_KEY_LEN, warn=_warn_once_suspect_key,
        read_existing=(None if _read_existing_key is _DEFAULT_READ_EXISTING_KEY
                       else _read_existing_key))


def prepare_for_run() -> bool:
    """Load the key before a run starts its first sandboxed child. With a key
    the launch guard cannot protect, or that cannot be loaded now, the run goes
    on and its rows are unsigned."""
    def load():
        key = _load_or_create_key()
        if key is None and _existing_sys.platform == "linux":
            # The loader gives no reason if a folder above the key is refused.
            from core.security.file_policy import FilePermissionRefused
            try:
                with _journal_material_use(_material_data_home(None), writer=True):
                    pass
            except FilePermissionRefused as refused:
                _warn_once_suspect_key(
                    _key_path(), "a folder above it is not private enough", str(refused))
        return key

    return _late_key.prepare_optional_key(_key_path(), load, _warn_once_suspect_key)


def key_usable() -> bool:
    """Whether this install can mint/verify tokens at all."""
    try:
        return bool(_load_or_create_key())
    except OSError:
        return False


def row_sha256(row: dict) -> str:
    """sha256 over the row's canonical JSON (token key excluded).

    Canonical form: :func:`core.json.utils.dumps_canonical` (stdlib
    ``sort_keys=True, separators=(",", ":"), default=str`` — the
    repo-wide frozen canonical byte form; its tests pin byte-identity
    against this function) — key order and whitespace don't matter,
    values do. The token covers the WHOLE row (verdict, source_hash,
    spans, producer, model, strategies, body, ...): partial coverage
    would let an attacker rewrite the unauthenticated remainder of a
    validly-stamped row."""
    scrubbed = {k: v for k, v in row.items() if k != TOKEN_KEY}
    canonical = dumps_canonical(scrubbed)
    digest = try_sha256_ascii(canonical, hashlib)
    if digest is not None:
        return digest
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# Domain separation: a token minted for another artifact class can
# never verify here even if a key were ever shared by mistake. The
# audit event log shares the journal's key (same trust domain —
# review-suppression authority in target-writable run dirs; deleting
# the key demotes both artifact classes together) but its own domain
# prefix, so journal tokens never authenticate audit-log rows or vice
# versa.
_JOURNAL_DOMAIN = b"review-journal-row\x00"
_AUDIT_LOG_DOMAIN = b"audit-log-row\x00"
_PREP_CACHE_DOMAIN = b"prep-cache-artifact\x00"
_COVERAGE_ROW_DOMAIN = b"coverage-analysed-row\x00"
_VALIDATION_OUTCOME_DOMAIN = b"validation-outcome-row\x00"


def _mac_message(
    sha256_hex: str,
    domain: bytes = _JOURNAL_DOMAIN,
    generation: int = 1,
) -> bytes:
    """MAC message for one row hash under one generation.

    Generation 1 is the legacy byte form every shipped token was
    minted with — it MUST stay byte-identical forever or every
    existing token demotes at once. Generations >= 2 bind the
    generation number into the message (NUL-terminated, so it can
    never collide with a hex row hash), which domain-separates the
    generations: a token minted at one generation cannot be replayed
    with another generation's tag.
    """
    if generation == 1:
        return domain + sha256_hex.encode("ascii")
    return (
        domain
        + f"g{generation}\x00".encode("ascii")
        + sha256_hex.encode("ascii")
    )


def _format_token(generation: int, mac_hex: str) -> str:
    return mac_hex if generation == 1 else f"g{generation}:{mac_hex}"


def _legacy_mint(
    row: dict, domain: bytes, generation: int | None = None,
) -> str | None:
    scope = _verification_context_if_present()
    if scope is not None:
        scope._fail(mac_key.ExistingKeyRefused("verification scope cannot mint"))
    gen = GENERATION_CURRENT if generation is None else generation
    try:
        key = _load_or_create_key()
    except OSError:
        return None
    if not key:
        return None
    mac_hex = hmac.new(
        key, _mac_message(row_sha256(row), domain, gen), hashlib.sha256,
    ).hexdigest()
    return _format_token(gen, mac_hex)


def _verify_sha(
    sha256_hex: str, mac_hex: str, domain: bytes, generation: int,
) -> bool:
    """Constant-time check of one MAC against one exact row hash
    under one generation. Outside an explicit verification scope, failure
    follows the legacy demote path. Scoped custody faults propagate."""
    scope = _verification_context_if_present()
    if scope is not None:
        return scope._verify_sha(sha256_hex, mac_hex, domain, generation)
    try:
        key = _load_or_create_key()
    except OSError:
        return False
    if not key:
        return False
    try:
        expected = hmac.new(
            key, _mac_message(sha256_hex, domain, generation),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected, mac_hex)
    except Exception:  # noqa: BLE001 — verification failure is the demote path, never an error
        return False


def _verify(row: dict, token: str | None, domain: bytes) -> bool:
    scope = _verification_context_if_present()
    if scope is not None:
        return scope._verify_row(row, token, domain)
    if not token:
        return False
    try:
        parsed = parse_token(token)
        if parsed is None:
            return False
        generation, mac_hex = parsed
        if generation not in _KNOWN_GENERATIONS:
            # Closed ladder: a generation this checkout has not
            # shipped verifies nowhere (fail-closed; the row demotes
            # to the unstamped tier like any unverifiable token).
            return False
        return _verify_sha(row_sha256(row), mac_hex, domain, generation)
    except (mac_key.ExistingKeyRefused, mac_key.ParentDataExclusionRefused):
        raise  # The key was not consulted: say so, never "tampered".
    except Exception:  # noqa: BLE001 — verification failure is the demote path, never an error
        return False


def mint_row(row: dict, *, expected_data_home: Path | None = None) -> str | None:
    """Hex HMAC-SHA256 token over the row's canonical payload, or
    None when no usable key is available. Writers treat None as
    "persist unstamped" — the fold then withholds credit and the
    function resurfaces for re-review."""
    return (_mint(row, _JOURNAL_DOMAIN) if expected_data_home is None else
            _mint(row, _JOURNAL_DOMAIN, expected_data_home=expected_data_home))


def verify_row(row: dict, token: str | None) -> bool:
    """Whether *token* is a valid MAC over *row*'s canonical payload
    under this install's key. Constant-time. A bad token or row, or an
    unusable key, is False: the caller's demote path. A key that could not be
    consulted right now raises the refusal instead, because False would
    call a genuine row tampered."""
    return _verify(row, token, _JOURNAL_DOMAIN)


def audit_log_run_binding(out_dir: Path | str) -> str:
    """The run identity bound into audit-log tokens: the run dir's
    resolved path. Derived — never stored in the row or read from a
    run-dir artifact (an attacker holding the run-dir write grant
    could plant any STORED identity alongside a copied log; the
    consumer's own directory cannot be forged from inside it). One
    derivation for writers and the reader."""
    try:
        return str(Path(out_dir).resolve())
    except OSError:
        return str(out_dir)


def _audit_domain(run_binding: str) -> bytes:
    return (_AUDIT_LOG_DOMAIN
            + run_binding.encode("utf-8", "surrogatepass") + b"\x00")


def mint_audit_log_row(row: dict, run_binding: str, *,
                       expected_data_home: Path | None = None) -> str | None:
    """Token for a ``.audit-log.jsonl`` row (the journal's sibling
    suppression lane): the resume path grants ``action=record`` /
    ``orchestrator_review`` rows review-SUPPRESSION authority, and the
    log lives in the same target-writable run dir whose forged-clean-
    row problem motivated the journal MAC. Same canonical form and
    key, own domain, RUN-BOUND via *run_binding*
    (:func:`audit_log_run_binding` — a row replayed from a sibling
    run's log must not verify). ``None`` = persist unstamped (the row
    keeps its telemetry value; it just never suppresses)."""
    return (_mint(row, _audit_domain(run_binding)) if expected_data_home is None else
            _mint(row, _audit_domain(run_binding), expected_data_home=expected_data_home))


def verify_audit_log_row(
    row: dict, token: str | None, run_binding: str,
) -> bool:
    """Audit-log twin of :func:`verify_row`, against the VERIFIER'S
    own run binding. Consumers that grant a row suppression authority
    MUST fail toward NOT suppressing when this returns False
    (unstamped legacy, tampered, and cross-run-replayed rows all
    re-review — the same posture as the journal's unstamped tier,
    which grants no fold credit or verdict authority either)."""
    return _verify(row, token, _audit_domain(run_binding))


def _prep_cache_domain(run_binding: str) -> bytes:
    return (_PREP_CACHE_DOMAIN
            + run_binding.encode("utf-8", "surrogatepass") + b"\x00")


def mint_prep_cache_row(row: dict, run_binding: str) -> str | None:
    """Token for a ``prep-cache/`` artifact row (fingerprint +
    payload): resumed segments serve these payloads back as
    MECHANICAL analysis inputs (detector results, codeql prep,
    consistency prepass), and the cache lives in the target-writable
    run dir while its fingerprint is computed over attacker-knowable
    inputs — so fingerprint equality alone authenticates nothing.
    Same canonical form and key as the journal, own domain, RUN-BOUND
    via :func:`audit_log_run_binding` (a payload replayed from a
    sibling run must not verify). ``None`` = persist unstamped (the
    loader then treats it as a miss and rebuilds — fail toward
    recompute)."""
    return _mint(row, _prep_cache_domain(run_binding))


def verify_prep_cache_row(
    row: dict, token: str | None, run_binding: str,
) -> bool:
    """Prep-cache twin of :func:`verify_audit_log_row`. Loaders MUST
    treat False as a cache miss (rebuild from the tree) — never serve
    an unverified payload."""
    return _verify(row, token, _prep_cache_domain(run_binding))


def _coverage_row_domain(tool: str) -> bytes:
    return (_COVERAGE_ROW_DOMAIN
            + str(tool).encode("utf-8", "surrogatepass") + b"\x00")


def mint_coverage_row(row: dict, tool: str) -> str | None:
    """Token for one ``functions_analysed`` row of a coverage record.

    Coverage records are the OTHER durable review-suppression lane
    beside the journal: a ``functions_analysed`` row under a
    review-grade tool label removes the named function from the gap
    fold's review queue, and the records live in the same
    target-writable run/project directories — a dropped
    ``coverage-llm.json`` naming a function silenced its review with
    no stamp, no verdict and no source evidence. Same canonical form
    and key as the journal, own domain.

    Per-ROW, not per-record, deliberately: the mark/unmark CLI and
    the run-completion snapshot read-modify-write whole records, so a
    record-level token would re-stamp — launder — any planted row
    that was sitting in the file when a legitimate writer next saved
    it. Rows are stamped once at CREATION (record builders, the mark
    CLI append) and copied verbatim by every RMW writer, so a planted
    row stays unstamped no matter how many legitimate saves follow.

    TOOL-BOUND: the record's ``tool`` label is part of the domain,
    because the label is what grades a row's authority — a row
    legitimately minted for a scanned-tier record (``understand``
    map-grade marks: examination evidence, never review credit) must
    not verify when replayed into a review-grade ``coverage-llm.json``.
    Not run-bound, same rationale as journal rows: records aggregate
    across runs by design and a replayed stamped row is genuine
    install history for the row it names.

    ``None`` = persist unstamped — the consumers
    (``core.coverage.importer.import_functions_analysed``,
    ``core.audit.gaps._build_covered_set``) then withhold review
    credit entirely: the store demotes the row to ``<tool>:machine``
    (examination evidence kept) and the gap views resurface the
    function. There is deliberately no source-hash escape — the span
    hash is unkeyed and computable from readable source, so it is
    currency evidence, never authorship. Authorship assurance is
    this token, nothing weaker."""
    return _mint(row, _coverage_row_domain(tool))


def verify_coverage_row(row: dict, token: str | None, tool: str) -> bool:
    """Coverage-row twin of :func:`verify_row`, against the record's
    ``tool`` label. Consumers that grant a row review-suppression
    authority MUST fail toward NOT suppressing when this returns
    False — a carried source hash is not an escape (unkeyed)."""
    return _verify(row, token, _coverage_row_domain(tool))


def coverage_row_provenance(row: dict, tool: str) -> str:
    """Tri-state provenance of one ``functions_analysed`` row dict —
    same tiers and consumer semantics as :func:`entry_provenance`
    (``tampered`` is attribution, not a security boundary: consumers
    give it unstamped-tier authority)."""
    token = row.get(TOKEN_KEY)
    if not token:
        return ROW_UNSTAMPED
    return (ROW_VERIFIED if verify_coverage_row(row, str(token), tool)
            else ROW_TAMPERED)


def _validation_outcome_domain(run_binding: str) -> bytes:
    return (_VALIDATION_OUTCOME_DOMAIN
            + run_binding.encode("utf-8", "surrogatepass") + b"\x00")


def mint_validation_outcome_row(row: dict, run_binding: str) -> str | None:
    """Token for one ``validation-outcomes.json`` row.

    The outcomes artifact is the graph's VALIDATES lane: each row with
    a resolvable ``finding_id`` mints an edge that removes the named
    entry→sink path from ``coverage_residual`` — "this path has been
    examined by /validate". The file lives in the same target-writable
    run dir as the journal (hostile target code executes during
    validation stages), and ``/project graph rebuild`` replays it long
    after the run, so an unauthenticated row is a standing
    never-validated-path suppression channel. Same canonical form and
    key as the journal, own domain, RUN-BOUND via
    :func:`audit_log_run_binding` — display finding ids repeat across
    targets, so a genuine stamped row replayed from another run's
    outcomes file could join a DIFFERENT target's finding by id and
    falsely retire its path. ``None`` = persist unstamped — the graph
    ingest then records the row as examination telemetry only (node
    minted, provenance recorded) and never mints the suppressing
    VALIDATES edge: the path stays in the residual and re-earns on its
    next live /validate run, which stamps."""
    return _mint(row, _validation_outcome_domain(run_binding))


def verify_validation_outcome_row(
    row: dict, token: str | None, run_binding: str,
) -> bool:
    """Validation-outcome twin of :func:`verify_audit_log_row`,
    against the VERIFIER'S own run binding. Consumers that grant a row
    residual-suppression authority MUST fail toward NOT suppressing
    when this returns False (unstamped legacy, tampered, and
    cross-run-replayed rows all leave the path in the residual)."""
    return _verify(row, token, _validation_outcome_domain(run_binding))


def validation_outcome_provenance(row: dict, run_binding: str) -> str:
    """Tri-state provenance of one validation-outcome row dict — same
    tiers and consumer semantics as :func:`entry_provenance`
    (``tampered`` is attribution, not a security boundary: consumers
    give it unstamped-tier authority)."""
    token = row.get(TOKEN_KEY)
    if not token:
        return ROW_UNSTAMPED
    return (ROW_VERIFIED
            if verify_validation_outcome_row(row, str(token), run_binding)
            else ROW_TAMPERED)


def entry_provenance(entry) -> str:
    """Tri-state provenance of a loaded ``ReviewJournalEntry``.

    * ``verified`` — token present and valid for the row's content
      under the generation it was minted with (see
      :func:`entry_provenance_detail` — legacy-generation and
      raw-form verification grant the SAME authority).
    * ``tampered`` — token present but invalid under every known
      generation: content edited, a row minted by another install,
      or a row written by a newer schema whose extra fields fall
      outside the shipped vocabulary. Consumers give these the same
      authority as ``unstamped`` (the token is strippable, so
      "tampered" is attribution, not a security boundary) but log
      them distinctly.
    * ``unstamped`` — no token (pre-MAC legacy or forged-unstamped):
      no fold credit, no verdict reuse — the function resurfaces and
      re-earns on its next live review, which stamps.
    """
    return entry_provenance_detail(entry)[0]


#: ``entry_provenance_detail`` reason strings — the fold's telemetry
#: bucket names. ``verified``-tier reasons first.
REASON_CURRENT_FORM = "current_form"
REASON_LEGACY_GENERATION = "legacy_generation"
REASON_RAW_FORM = "raw_form"
REASON_UNSTAMPED = "unstamped"
REASON_MALFORMED_TOKEN = "malformed_token"
REASON_UNKNOWN_GENERATION = "unknown_generation"
REASON_HASH_MISMATCH = "hash_mismatch"


def entry_provenance_detail(entry) -> tuple[str, str]:
    """``(tier, reason)`` provenance of a loaded entry.

    The tier is :func:`entry_provenance`'s tri-state; the reason is
    the telemetry bucket that keeps canonicalisation drift loud in
    the fold log:

    * ``verified`` / ``current_form`` — token verifies over this
      reader's dataclass projection at the current generation.
    * ``verified`` / ``legacy_generation`` — token verifies over the
      projection under an OLDER ladder generation. Same authority;
      the index merge re-stamps these at the current generation.
    * ``verified`` / ``raw_form`` — the projection is lossy for this
      row (the persisted row carries shipped-vocabulary fields this
      reader's dataclass does not know) and the token verifies over
      the loader-stashed persisted-raw form instead. Same authority:
      the raw bytes are exactly what the writer minted, and the
      consumer only ever acts on the MAC-covered subset it can see.
    * ``tampered`` / ``hash_mismatch`` — no generation and no
      enumerated form verifies: edited content, a foreign key, a
      reduced copy whose stamped field a version-skewed merge
      dropped, or a covered field outside the shipped vocabulary.
    * ``tampered`` / ``unknown_generation`` — well-formed tag naming
      a generation outside the closed ladder.
    * ``tampered`` / ``malformed_token`` — token fits no shipped
      token grammar at all.
    * ``unstamped`` / ``unstamped`` — no token.
    """
    token = getattr(entry, "integrity", None)
    if not token:
        return ROW_UNSTAMPED, REASON_UNSTAMPED
    parsed = parse_token(token)
    if parsed is None:
        return ROW_TAMPERED, REASON_MALFORMED_TOKEN
    generation, mac_hex = parsed
    if generation not in _KNOWN_GENERATIONS:
        return ROW_TAMPERED, REASON_UNKNOWN_GENERATION
    try:
        projected_sha = row_sha256(entry.to_dict())
    except Exception:  # noqa: BLE001 — verification failure is the demote path, never an error
        projected_sha = None
    if projected_sha is not None and _verify_sha(
            projected_sha, mac_hex, _JOURNAL_DOMAIN, generation):
        return ROW_VERIFIED, (
            REASON_CURRENT_FORM if generation == GENERATION_CURRENT
            else REASON_LEGACY_GENERATION)
    raw_form = getattr(entry, RAW_FORM_ATTR, None)
    if raw_form:
        raw_sha, extra_keys = raw_form
        vocabulary = _GENERATION_VOCABULARY.get(generation, frozenset())
        # Vocabulary bound: extra keys outside the enumerated shipped
        # vocabulary never verify — a future writer's covered
        # (possibly authority-bearing) field must gate this reader's
        # authority grant, not slide past it.
        if frozenset(extra_keys) <= vocabulary and _verify_sha(
                raw_sha, mac_hex, _JOURNAL_DOMAIN, generation):
            return ROW_VERIFIED, REASON_RAW_FORM
    return ROW_TAMPERED, REASON_HASH_MISMATCH


__all__ = [
    "GENERATION_CURRENT",
    "RAW_FORM_ATTR",
    "REASON_CURRENT_FORM",
    "REASON_HASH_MISMATCH",
    "REASON_LEGACY_GENERATION",
    "REASON_MALFORMED_TOKEN",
    "REASON_RAW_FORM",
    "REASON_UNKNOWN_GENERATION",
    "REASON_UNSTAMPED",
    "RETIRED_ROW_FIELDS",
    "ROW_TAMPERED",
    "ROW_UNSTAMPED",
    "ROW_VERIFIED",
    "TOKEN_KEY",
    "audit_log_run_binding",
    "coverage_row_provenance",
    "entry_provenance",
    "entry_provenance_detail",
    "key_usable",
    "mint_audit_log_row",
    "mint_coverage_row",
    "mint_prep_cache_row",
    "mint_row",
    "parse_token",
    "row_sha256",
    "token_generation",
    "verify_audit_log_row",
    "verify_coverage_row",
    "verify_prep_cache_row",
    "verify_row",
    "existing_key_verification",
    "require_existing_key_verification",
]


# Explicit original read-only verification scope. This is mechanical custody,
# not a Runtime/Scope issuer, writer fence, immutable-file or migration API.
_EXISTING_VERIFICATION = _ExistingContextVar("original_journal_existing_key", default=None)
_EXISTING_VERIFICATION_SEAL = object()
_JOURNAL_MATERIAL = _ExistingContextVar("original_journal_material_use", default=None)
_EXISTING_VERIFICATIONS: _existing_weakref.WeakSet = _existing_weakref.WeakSet()


def _existing_task():
    # Do not create/import an event loop merely to inspect task ownership.
    module = _existing_sys.modules.get("asyncio")
    if module is None:
        return None
    try:
        return module.current_task()
    except RuntimeError:
        return None


def _existing_environment():
    values = tuple(os.environ.get(name) for name in ("HOME", "XDG_DATA_HOME"))
    if any(type(value) is not str or not value.startswith("/") for value in values):
        raise mac_key.ExistingKeyRefused("explicit original journal environment required")
    return values


def _existing_out(out_dir):
    path = Path(out_dir)
    if not path.is_absolute():
        raise mac_key.ExistingKeyRefused("absolute original journal output required")
    path = path.resolve(strict=True)
    if not path.is_dir():
        raise mac_key.ExistingKeyRefused("original journal output directory required")
    return path


def _existing_protected(error, budget_type):
    return not isinstance(error, Exception) or isinstance(error, budget_type)


def _finish_existing_verification(primary, faults, budget_type):
    """Select original typed terminals; never classify messages or retry."""
    selected = primary
    if primary is None or not _existing_protected(primary[0], budget_type):
        selected = next((item for item in faults if _existing_protected(item[0], budget_type)),
                        primary or (faults[0] if faults else None))
    if selected is None:
        return
    if faults:
        try:
            selected[0].add_note("original existing-key scope cleanup/validation also failed")
        except BaseException:
            pass  # Diagnostics never replace the selected original exception.
    if primary is not None and selected[0] is primary[0]:
        raise BaseException.with_traceback(selected[0], selected[1])
    raise BaseException.with_traceback(selected[0], selected[1]) from (primary[0] if primary else None)


def _require_material_lease(lease, data_home, writer):
    from core.security._journal_material_lock import JournalMaterialLock
    if (type(lease) is not JournalMaterialLock
            or lease._journal_task is not _existing_task()
            or lease._root != os.fspath(data_home) or lease._writer is not writer
            or lease._journal_environment != tuple(os.environ.get(n) for n in ("HOME", "XDG_DATA_HOME"))):
        error = mac_key.ExistingKeyRefused("original material scope association changed")
        if type(lease) is JournalMaterialLock:
            lease._fail(error)
        raise error
    descriptor_scope = lease._journal_descriptor_scope
    if descriptor_scope is not None:
        descriptor_scope.require_active()
    lease.require_current()
    return lease


def _invalidate_original_journal_child_contexts():
    # Copied references only; registry owns all child OS closes. This does
    # not erase Python/HMAC memory copied at fork or authenticate a caller.
    _JOURNAL_MATERIAL.set(None)
    _EXISTING_VERIFICATION.set(None)


@_existing_contextmanager
def _journal_material_use(
    data_home, *, writer, protect_private_fds=False, borrowed_descriptor_scope=None,
):
    """One original material lease; strict selected paths also track FDs.

    Original key retirement and allocator cleanup precede material unlock.
    Artifact publication remains outside this scope. Fixed configuration
    selection and retirement complete before entry to this material scope.
    """
    with mac_key._original_normal_custody():
        if writer is True and mac_key._original_metadata_material_active():
            raise mac_key.ParentDataExclusionRefused("metadata preparation cannot acquire writer material")
        from core.llm.budget_errors import LLMBudgetExceededError
        from core.security._retirement_exception import exception_state as _retirement_state
        from core.startup._journal_initial_origin import require_initial_journal_origin
        if protect_private_fds:
            require_initial_journal_origin(data_home)
        from core.security._journal_material_lock import JournalMaterialLock
        from core.security._journal_refusal import (
            JournalProtectionRefused, JournalProtectionCheckFailed,
        )

        if type(protect_private_fds) is not bool:
            raise mac_key.ExistingKeyRefused("original descriptor policy required")
        if borrowed_descriptor_scope is not None and not protect_private_fds:
            raise mac_key.ExistingKeyRefused("borrowed descriptors require original selected custody")
        current = _JOURNAL_MATERIAL.get()
        if current is not None:
            _require_material_lease(current, data_home, writer)
            if (borrowed_descriptor_scope is not None
                    and borrowed_descriptor_scope is not current._journal_descriptor_scope):
                current._fail(mac_key.ExistingKeyRefused("borrowed original allocator changed"))
            if protect_private_fds and current._journal_descriptor_scope is None:
                current._fail(mac_key.ExistingKeyRefused("late descriptor protection upgrade refused"))
            try:
                yield current
            except JournalProtectionCheckFailed as transport:
                # Keep the original first failure in the lease while retaining
                # typed transport across this nested owner boundary. Otherwise
                # _fail could replace transport with a cached ordinary error.
                try:
                    current._fail(transport.original)
                except BaseException as selected:
                    if (_existing_protected(selected, LLMBudgetExceededError)
                            or isinstance(selected, JournalProtectionRefused)):
                        raise
                    if selected is transport.original:
                        raise transport
                    raise JournalProtectionCheckFailed(selected) from None
            except BaseException as error:
                try:
                    current._fail(error)
                except BaseException:
                    # Poison remains sticky, but a body Budget/interrupt is the
                    # protected primary; a cached ordinary failure cannot replace
                    # it before outer retirement has a chance to select priority.
                    if _existing_protected(error, LLMBudgetExceededError):
                        raise error
                    raise
            _require_material_lease(current, data_home, writer)
            return
        descriptor_scope = None
        owns_descriptor_scope = False
        allocation_partition = None
        lease = None
        primary = None
        faults = []
        token = None
        try:
            if protect_private_fds:
                # Complete this dependency/hook BEFORE the first private FD.
                # Supported import/fork/resource profile still needs qualification.
                from core.security._journal_child_descriptors import DescriptorScope, active_scope
                if borrowed_descriptor_scope is None:
                    descriptor_scope = DescriptorScope()
                    owns_descriptor_scope = True  # Retire partial entry too.
                    descriptor_scope.enter()
                else:
                    if (type(borrowed_descriptor_scope) is not DescriptorScope
                            or active_scope() is not borrowed_descriptor_scope):
                        raise mac_key.ExistingKeyRefused("active original borrowed allocator required")
                    borrowed_descriptor_scope.require_active()
                    descriptor_scope = borrowed_descriptor_scope
                    allocation_partition = descriptor_scope._begin_allocation_partition()
                descriptor_scope.bind_child_invalidator(_invalidate_original_journal_child_contexts)
            lease = (JournalMaterialLock(data_home, writer=writer) if descriptor_scope is None
                     else JournalMaterialLock(data_home, writer=writer, descriptor_scope=descriptor_scope))
            lease._journal_descriptor_scope = descriptor_scope
            lease._journal_task = _existing_task()
            lease._journal_environment = tuple(os.environ.get(n) for n in ("HOME", "XDG_DATA_HOME"))
            lease.acquire()
            token = _JOURNAL_MATERIAL.set(lease)
            _require_material_lease(lease, data_home, writer)
            yield lease
        except BaseException as error:
            primary = error
        if lease is not None:
            try:
                _require_material_lease(lease, data_home, writer)
            except BaseException as error:
                faults.append(error)
        if token is not None:
            try:
                _JOURNAL_MATERIAL.reset(token)
            except BaseException as error:
                faults.append(error)
        if descriptor_scope is not None and (owns_descriptor_scope or allocation_partition is not None):
            try:
                # A borrowed registry also owns an OUTER artifact token. Retire
                # only this reader's new allocator positives before unlock.
                errors = (descriptor_scope.flush_unadopted() if owns_descriptor_scope
                          else allocation_partition.flush_unadopted())
                if type(errors) is not list or any(not isinstance(e, BaseException) for e in errors):
                    raise mac_key.ExistingKeyRefused("invalid allocator retirement acknowledgement")
                faults.extend(errors)
            except BaseException as error:
                faults.append(error)
        if lease is not None:
            try:
                errors = lease.close_owned()
                if type(errors) is not list or any(not isinstance(e, BaseException) for e in errors):
                    raise mac_key.ExistingKeyRefused("invalid material retirement acknowledgement")
                faults.extend(errors)
            except BaseException as error:
                faults.append(error)
        if descriptor_scope is not None and (owns_descriptor_scope or allocation_partition is not None):
            try:
                # Lease consumers have retired. A borrowed partition checks only
                # its new records, leaving the original outer scope/FD active.
                errors = (descriptor_scope.retire() if owns_descriptor_scope
                          else allocation_partition.finish())
                if type(errors) is not list or any(not isinstance(e, BaseException) for e in errors):
                    raise mac_key.ExistingKeyRefused("invalid descriptor retirement acknowledgement")
                faults.extend(errors)
            except BaseException as error:
                faults.append(error)
        # Hold raw errors until every key/context/lease retirement was attempted.
        # Metadata capture cannot prevent a later cleanup attempt.
        primary_state = None if primary is None else _retirement_state(primary)
        fault_states = [_retirement_state(error) for error in faults]
        _finish_existing_verification(primary_state, fault_states, LLMBudgetExceededError)


class _ExistingJournalVerification:
    """Process/thread/task-local original reader custody; never public DATA.

    Sampling detects observed object/path/material changes, not every possible
    mutation between samples. A separately trusted original owner must supply
    lifetime exclusion where that stronger property is required. Python-private
    registration and type checks are not protection from hostile in-process code.
    """

    def __init__(self, seal, expected_data_home, out_dir, budget_type):
        if seal is not _EXISTING_VERIFICATION_SEAL:
            raise mac_key.ExistingKeyRefused("original journal scope construction required")
        self._environment = _existing_environment()
        self._data_home = Path(expected_data_home)
        if (not self._data_home.is_absolute()
                or str(self._data_home) != self._environment[1]):
            raise mac_key.ExistingKeyRefused("original journal data-root mismatch")
        self._path = self._data_home / "raptor" / "journal-mac.key"
        if _key_path() != self._path:
            raise mac_key.ExistingKeyRefused("original journal key selection mismatch")
        self._out_request = Path(out_dir)
        self._out = _existing_out(self._out_request)
        out_info = os.stat(self._out, follow_symlinks=False)
        self._out_identity = (out_info.st_dev, out_info.st_ino, out_info.st_mode, out_info.st_uid)
        if self._path.is_relative_to(self._out) or self._out.is_relative_to(self._path.parent):
            raise mac_key.ExistingKeyRefused("journal key/output overlap refused")
        self._pid = os.getpid()
        self._thread = _existing_threading.get_ident()
        self._task = _existing_task()
        self._budget_type = budget_type
        self._material_lease = _JOURNAL_MATERIAL.get()
        self._key = None
        self._failure = None
        self._state = "new"

    def __repr__(self):
        return "<original existing-key journal verification>"

    def _fail(self, error):  # type: (...) -> NoReturn
        if self._failure is None:
            self._failure = error
        self._state = "faulted"
        # Keep the sticky first failure, while propagating a new protected
        # body error as the primary for the outer all-retirement selector.
        if _existing_protected(error, self._budget_type):
            raise error
        raise self._failure

    def _acquire(self):
        # Retain the original object BEFORE its acquisition can fail.
        lease = self._material_lease
        descriptor_scope = None
        if lease is not None:
            _require_material_lease(lease, self._data_home, False)
            descriptor_scope = lease._journal_descriptor_scope
        self._key = (mac_key.prepare_existing_key(self._path, key_len=_KEY_LEN)
                     if descriptor_scope is None else mac_key.prepare_existing_key(
                         self._path, key_len=_KEY_LEN, descriptor_scope=descriptor_scope))
        if not mac_key.is_original_existing_key(self._key):
            self._fail(mac_key.ExistingKeyRefused("original existing-key handle required"))
        if self._key.acquire() is not None:
            self._fail(mac_key.ExistingKeyRefused("invalid original key acquisition acknowledgement"))

    def require_current(self, *, out_dir=None) -> object:
        try:
            if (type(self) is not _ExistingJournalVerification
                    or self not in _EXISTING_VERIFICATIONS
                    or _EXISTING_VERIFICATION.get() is not self
                    or self._state != "active"
                    or os.getpid() != self._pid
                    or _existing_threading.get_ident() != self._thread
                    or _existing_task() is not self._task):
                raise mac_key.ExistingKeyRefused("original journal scope is not current")
            if self._material_lease is not None:
                _require_material_lease(self._material_lease, self._data_home, False)
                if _JOURNAL_MATERIAL.get() is not self._material_lease:
                    raise mac_key.ExistingKeyRefused("original material scope association changed")
            elif _JOURNAL_MATERIAL.get() is not None:
                raise mac_key.ExistingKeyRefused("late material protection upgrade refused")
            if self._failure is not None:
                raise self._failure
            if (_existing_environment() != self._environment or _key_path() != self._path
                    or (out_dir is not None and _existing_out(out_dir) != self._out)):
                raise mac_key.ExistingKeyRefused("original journal environment/output changed")
            if (_existing_out(self._out_request) != self._out
                    or _existing_out(self._out) != self._out):
                raise mac_key.ExistingKeyRefused("original journal output alias changed")
            out_info = os.stat(self._out, follow_symlinks=False)
            if (out_info.st_dev, out_info.st_ino, out_info.st_mode, out_info.st_uid) != self._out_identity:
                raise mac_key.ExistingKeyRefused("original journal output identity changed")
            if (not mac_key.is_original_existing_key(self._key)
                    or self._key.require_current() is not None):
                raise mac_key.ExistingKeyRefused("original existing-key custody unavailable")
            return None
        except BaseException as error:
            self._fail(error)

    def _require_request(self, expected_data_home, out_dir):
        if Path(expected_data_home) != self._data_home or _existing_out(out_dir) != self._out:
            self._fail(mac_key.ExistingKeyRefused("nested journal scope association differs"))
        if self.require_current(out_dir=out_dir) is not None:
            self._fail(mac_key.ExistingKeyRefused("invalid journal scope acknowledgement"))

    def _verify_sha(self, sha256_hex, mac_hex, domain, generation):
        if self.require_current() is not None:
            self._fail(mac_key.ExistingKeyRefused("invalid journal scope acknowledgement"))
        try:
            key = self._key._verification_material()
        except BaseException as error:
            self._fail(error)
        if type(key) is not bytes or len(key) != _KEY_LEN:
            self._fail(mac_key.ExistingKeyRefused("original verification material refused"))
        try:
            expected = hmac.new(key, _mac_message(sha256_hex, domain, generation),
                                hashlib.sha256).hexdigest()
            result = hmac.compare_digest(expected, mac_hex)
        except Exception as error:
            if _existing_protected(error, self._budget_type):
                raise
            result = False  # Pure malformed-crypto input, never a key fallback.
        if self.require_current() is not None:
            self._fail(mac_key.ExistingKeyRefused("invalid journal scope acknowledgement"))
        return result

    def _verify_row(self, row, token, domain):
        if self.require_current() is not None:
            self._fail(mac_key.ExistingKeyRefused("invalid journal scope acknowledgement"))
        parsed = None
        digest = None
        try:
            parsed = parse_token(token) if token else None
            if parsed is not None and parsed[0] in _KNOWN_GENERATIONS:
                digest = row_sha256(row)
        except Exception as error:
            if _existing_protected(error, self._budget_type):
                raise
            parsed = None
        # Key operations deliberately stay OUTSIDE the legacy broad catch.
        if parsed is not None and digest is not None and parsed[0] in _KNOWN_GENERATIONS:
            return self._verify_sha(digest, parsed[1], domain, parsed[0])
        if self.require_current() is not None:
            self._fail(mac_key.ExistingKeyRefused("invalid journal scope acknowledgement"))
        return False


def _verification_context_if_present():
    value = _EXISTING_VERIFICATION.get()
    if value is None:
        return None
    if type(value) is not _ExistingJournalVerification or value not in _EXISTING_VERIFICATIONS:
        raise mac_key.ExistingKeyRefused("original journal verification registration unavailable")
    if value.require_current() is not None:
        value._fail(mac_key.ExistingKeyRefused("invalid journal scope acknowledgement"))
    return value


def require_existing_key_verification(*, out_dir):
    """Fixed readers require this ORIGINAL context, never a caller callback.

    A successful mechanical check authenticates no Runtime, issuer, source,
    run admission or immutable-file premise. Those remain original-owner inputs.
    """
    value = _verification_context_if_present()
    if value is None:
        raise mac_key.ExistingKeyRefused("original existing-key verification scope required")
    if value.require_current(out_dir=out_dir) is not None:
        value._fail(mac_key.ExistingKeyRefused("invalid journal scope acknowledgement"))
    return value


@_existing_contextmanager
def existing_key_verification(
    *, expected_data_home, out_dir, require_material_custody=False, descriptor_scope=None,
):
    """Preserve unselected observer compatibility; strict selection joins custody.

    False adds no sidecar or native-hook requirement on any platform. True is
    an operation request only: a genuine original initial selection must exist,
    and material/descriptor admission still may refuse. This is not launch or
    final-policy authority, a caller-supplied receipt, or an activation switch.
    """
    if type(require_material_custody) is not bool:
        raise mac_key.ExistingKeyRefused("original material operation mode required")
    if descriptor_scope is not None and not require_material_custody:
        raise mac_key.ExistingKeyRefused("borrowed registry requires original material custody")
    if not require_material_custody:
        with _existing_key_verification_body(
            expected_data_home=expected_data_home, out_dir=out_dir,
        ) as value:
            yield value
        return
    from core.security._journal_refusal import original_journal_protection_check
    from core.startup._journal_initial_origin import require_initial_journal_origin
    # Transport wraps the whole original protection scope, including entry
    # and all retirement; environmental launch/fallback is not executed here.
    with original_journal_protection_check():
        require_initial_journal_origin(expected_data_home)
        with mac_key._original_normal_custody(), mac_key._original_parent_data_exclusion():
            current = _verification_context_if_present()
            if current is not None and current._material_lease is None:
                current._fail(mac_key.ExistingKeyRefused("late material protection upgrade refused"))
            material_context = (_journal_material_use(
                expected_data_home, writer=False, protect_private_fds=True,
            ) if descriptor_scope is None else _journal_material_use(
                expected_data_home, writer=False, protect_private_fds=True,
                borrowed_descriptor_scope=descriptor_scope,
            ))
            with material_context:
                with _existing_key_verification_body(
                    expected_data_home=expected_data_home, out_dir=out_dir,
                ) as value:
                    yield value


@_existing_contextmanager
def _existing_key_verification_body(*, expected_data_home, out_dir):
    """One existing-only owning scope; nested fixed readers borrow SAME key.

    The caller must independently select a legitimate original key/environment
    and exclude hostile mutation where required. No key is created or selected
    by child DATA. Parent verification needs no child Runtime. Validation and
    cleanup MUST finish before verified return or parent ACK. This API grants
    no permission to perform any IO in an unadmitted execution profile.
    """
    current = _verification_context_if_present()
    if current is not None:
        current._require_request(expected_data_home, out_dir)
        yield current
        current._require_request(expected_data_home, out_dir)
        return  # Borrowed scope never closes/reopens or resets the owner token.

    # Exact original terminal type, loaded before any descriptor acquisition.
    # No LLMClient/provider construction or message-based classification.
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.security._retirement_exception import exception_state as _retirement_state
    value = _ExistingJournalVerification(
        _EXISTING_VERIFICATION_SEAL, expected_data_home, out_dir, LLMBudgetExceededError)
    token = None
    primary = None
    faults = []
    try:
        value._acquire()
        _EXISTING_VERIFICATIONS.add(value)
        token = _EXISTING_VERIFICATION.set(value)
        value._state = "active"
        if value.require_current() is not None:
            value._fail(mac_key.ExistingKeyRefused("invalid journal scope acknowledgement"))
        yield value
    except BaseException as error:
        primary = error

    if value._state in ("active", "faulted"):
        try:
            if value.require_current() is not None:
                value._fail(mac_key.ExistingKeyRefused("invalid journal scope acknowledgement"))
        except BaseException as error:
            faults.append(error)
    # Close known owned resources and restore context independently, even if
    # one step fails. A close-after-effect fault is UNKNOWN, never retried.
    value._state = "closed"
    _EXISTING_VERIFICATIONS.discard(value)
    if value._key is not None:
        try:
            errors = value._key.close_owned()
            if type(errors) is not list or any(not isinstance(e, BaseException) for e in errors):
                raise mac_key.ExistingKeyRefused("invalid original key cleanup result")
            faults.extend(errors)
        except BaseException as error:
            faults.append(error)
    if token is not None:
        try:
            _EXISTING_VERIFICATION.reset(token)
        except BaseException as error:
            faults.append(error)
    # Capture builtin exception metadata only after every local retirement attempt.
    primary = _retirement_state(primary) if primary is not None else None
    faults = [_retirement_state(error) for error in faults]
    _finish_existing_verification(primary, faults, LLMBudgetExceededError)


# Separate artifact domain only: no global generation or legacy row changes.
_ORDINARY_COMMIT_DOMAIN = b"original-ordinary-g-commit-v2\x00"


def _ordinary_commit_domain(run_binding):
    from .ordinary_commit import ordinary_run_binding_data
    if not ordinary_run_binding_data(run_binding):
        raise ValueError("ordinary_commit_run_binding")
    # Same maintained resolved-path identity as the original writer/reader;
    # preserve the isolated G domain and all legacy/audit domains unchanged.
    return _ORDINARY_COMMIT_DOMAIN + run_binding.encode("utf-8", "surrogatepass") + b"\x00"


def mint_ordinary_commit(row, run_binding):
    if type(row) is not dict or row.get("role") != "original-ordinary-g-commit-v2":
        raise ValueError("ordinary_commit_closed_role")
    return _mint(row, _ordinary_commit_domain(run_binding))


def verify_ordinary_commit(row, token, run_binding):
    if type(row) is not dict or row.get("role") != "original-ordinary-g-commit-v2":
        return False
    try:
        return _verify(row, token, _ordinary_commit_domain(run_binding))
    except (TypeError, ValueError):
        return False


def _material_data_home(expected_data_home):
    if expected_data_home is None:
        return _key_path().parent.parent
    raw = os.fspath(expected_data_home)
    if (type(raw) is not str or not raw.startswith("/") or raw == "/"
            or "\x00" in raw or any(p in ("", ".", "..") for p in raw.split("/")[1:])):
        raise mac_key.ExistingKeyRefused("explicit selected journal data root required")
    environment = _existing_environment()
    if any("\x00" in value for value in environment) or environment[1] != raw:
        raise mac_key.ExistingKeyRefused("selected journal root and explicit environment disagree")
    return Path(raw)


def _load_or_create_key_body(*, expected_data_home: Path | None = None) -> bytes | None:
    """Read the key, lazily creating it (0700 dir, 0600 file, O_EXCL)
    if absent — the shared hardened discipline in
    :func:`core.security.mac_key.load_or_create_key`. Returns None
    when a key file exists but is unusable — the suspect key is never
    used, never replaced. The creation-race loser polls through the
    winner's create-to-write window instead of mis-flagging the
    mid-write key as suspect (which left the loser's rows unstamped —
    demoted to the no-reuse tier — under a false suspect-key
    warning)."""
    scope = _verification_context_if_present()
    if scope is not None:
        scope._fail(mac_key.ExistingKeyRefused("verification scope cannot load or create keys"))
    if expected_data_home is None:
        return mac_key.load_or_create_key(
            _key_path(), key_len=_KEY_LEN, warn=_warn_once_suspect_key,
            read_existing=_read_existing_key)
    # This PATH is caller-owned selection, not an issuer capability. The
    # actual first-party selector/dispatch must supply it before request DATA.
    raw = os.fspath(expected_data_home)
    if (type(raw) is not str or not raw.startswith("/") or raw == "/"
            or "\x00" in raw or any(part in ("", ".", "..") for part in raw.split("/")[1:])):
        raise mac_key.ExistingKeyRefused("explicit selected journal data root required")
    environment = _existing_environment()
    if any("\x00" in value for value in environment) or environment[1] != raw:
        raise mac_key.ExistingKeyRefused("selected journal root and explicit environment disagree")
    # Pass the fixed selected path into the actual original loader. Even a
    # later ambient change cannot select another key during this operation.
    from core.llm.budget_errors import LLMBudgetExceededError

    material = _require_material_lease(_JOURNAL_MATERIAL.get(), Path(raw), True)
    descriptor_scope = material._journal_descriptor_scope

    # Use the actual original strict reader rather than an opaque callback.
    # Its same-FD gate remains usable for a pre-enrolled object after sealing;
    # malformed existing material refuses before any creator attempt.
    key = mac_key.load_or_create_key(
        Path(raw) / "raptor" / "journal-mac.key", key_len=_KEY_LEN,
        warn=_warn_once_suspect_key,
        terminal_type=LLMBudgetExceededError, cooperative_material=True,
        descriptor_scope=descriptor_scope)
    if _existing_environment() != environment:
        raise mac_key.ExistingKeyRefused("journal environment changed during material operation")
    if type(key) is not bytes or len(key) != _KEY_LEN:
        raise mac_key.ExistingKeyRefused("selected journal key unavailable; no unstamped fallback")
    return key


# Shorter than the 30 s deadline of a resume-journal write, which may contain it.
_BUSY_LOCK_WAIT_SECONDS = 5.0
# A whole wait was in vain, so the holder is stuck: hundreds of rows must not each
# wait that long, only 1 s. The next row that gets the lock ends this.
_BUSY_LOCK_STUCK = False
# Operations that ended without the key for that reason, by thread.
_BUSY_LOCK_GIVEN_UP: dict[int, int] = {}


def busy_lock_refusals(*, this_thread: bool = False) -> int:
    """How often a busy key was given up: those rows are unsigned or unchecked, not false."""
    if this_thread:
        return _BUSY_LOCK_GIVEN_UP.get(_existing_threading.get_ident(), 0)
    return sum(list(_BUSY_LOCK_GIVEN_UP.values()))


def _when_lock_is_free(work, data_home=None):
    """Run *work* with the ambient key material, after another process that uses it.

    One acquisition gives up after a quarter of a second. On a busy machine or
    beside a second run, giving up there lost the row that was being signed, or
    called a genuine row unverified. Each attempt is a new acquisition with all
    its checks. Every other refusal ends the wait at once.
    """
    global _BUSY_LOCK_STUCK
    from core.security._journal_material_lock import JournalMaterialLockBusy
    from time import monotonic, sleep
    deadline = monotonic() + (1.0 if _BUSY_LOCK_STUCK else _BUSY_LOCK_WAIT_SECONDS)
    while True:
        try:
            with _journal_material_use(
                    _material_data_home(None) if data_home is None else data_home, writer=True):
                _BUSY_LOCK_STUCK = False
                return work()
        except JournalMaterialLockBusy:
            if monotonic() >= deadline:
                _BUSY_LOCK_STUCK = True
                _BUSY_LOCK_GIVEN_UP[_existing_threading.get_ident()] = busy_lock_refusals(this_thread=True) + 1
                raise
        sleep(0.02)


def _load_or_create_key(*, expected_data_home: Path | None = None) -> bytes | None:
    if expected_data_home is None:
        mac_key._require_explicit_original_descriptor_scope(None)
    material = _JOURNAL_MATERIAL.get()
    if (expected_data_home is None and material is not None
            and material._journal_descriptor_scope is not None):
        material._fail(mac_key.ExistingKeyRefused("ambient key operation inside selected custody refused"))
    scope = _verification_context_if_present()
    if scope is not None:
        scope._fail(mac_key.ExistingKeyRefused("verification scope cannot load or create keys"))
    if expected_data_home is None:
        if _existing_sys.platform != "linux":
            return _legacy_load_or_create_key()
        from core.security._journal_material_lock import (
            JournalMaterialLockRefused, warn_refused_folder,
        )
        from core.security.file_policy import FilePermissionRefused
        try:
            return _when_lock_is_free(_legacy_load_or_create_key)
        except (OSError, JournalMaterialLockRefused, FilePermissionRefused) as error:
            warn_refused_folder(error)
            return None
    from core.security._journal_refusal import original_journal_protection_check
    with original_journal_protection_check():
        with _journal_material_use(
            _material_data_home(expected_data_home), writer=True, protect_private_fds=True,
        ):
            return _load_or_create_key_body(expected_data_home=expected_data_home)


def _mint(row: dict, domain: bytes, generation: int | None = None,
          *, expected_data_home: Path | None = None) -> str | None:
    if expected_data_home is None:
        mac_key._require_explicit_original_descriptor_scope(None)
    material = _JOURNAL_MATERIAL.get()
    if (expected_data_home is None and material is not None
            and material._journal_descriptor_scope is not None):
        material._fail(mac_key.ExistingKeyRefused("ambient mint inside selected custody refused"))
    scope = _verification_context_if_present()
    if scope is not None:
        scope._fail(mac_key.ExistingKeyRefused("verification scope cannot mint"))
    if expected_data_home is None:
        if _existing_sys.platform != "linux":
            return _legacy_mint(row, domain, generation)
        from core.security._journal_material_lock import JournalMaterialLockRefused
        from core.security.file_policy import FilePermissionRefused
        try:
            return _when_lock_is_free(lambda: _legacy_mint(row, domain, generation))
        except (OSError, JournalMaterialLockRefused, FilePermissionRefused):
            return None
    from core.security._journal_refusal import original_journal_protection_check
    with original_journal_protection_check():
        with _journal_material_use(
            _material_data_home(expected_data_home), writer=True, protect_private_fds=True,
        ):
            gen = GENERATION_CURRENT if generation is None else generation
            key = _load_or_create_key(expected_data_home=expected_data_home)
            if type(key) is not bytes or len(key) != _KEY_LEN:
                raise mac_key.ExistingKeyRefused("selected original mint requires usable key")
            mac_hex = hmac.new(
                key, _mac_message(row_sha256(row), domain, gen), hashlib.sha256,
            ).hexdigest()
            return _format_token(gen, mac_hex)
