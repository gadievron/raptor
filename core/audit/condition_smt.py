"""Constant-to-SMT bridge for guard sufficiency.

Bridges the concrete_values extracted by condition_extraction (Layer 0/2)
into Z3 SMT queries via the existing path_feasibility infrastructure.

Answers: "Given this guard checks `len < MAX_SIZE` where MAX_SIZE=1024,
and the sink is memcpy(dst, src, len) where dst is 256 bytes, is the
guard sufficient to prevent overflow?"

The key insight from the CPG paper: once you have CONCRETE values from
constant resolution, you can PROVE guard insufficiency mechanically.
A guard `if (n < 4096)` doesn't prevent overflow into a 256-byte buffer.
"""

from __future__ import annotations

import functools
import logging
import re
from itertools import islice
from dataclasses import asdict, dataclass, field, fields as dataclass_fields
from typing import Any, TYPE_CHECKING
from core.source.lines import iter_source_lines, split_lines as _NARROW_LINES_IMPL


if TYPE_CHECKING:
    from tree_sitter import Node
    from .condition_extraction import GuardCondition, SinkGuard
    from pathlib import Path

logger = logging.getLogger(__name__)

_NARROW_TYPE_IMPL = type

_SMT_AND_WORD_RE = re.compile(r"(?<![\w.])and(?![\w.])")
_SMT_ELSE_WORD_RE = re.compile(r"\belse\b")
_SMT_LOCK_CALL_RE = re.compile(r"\b(\w+_lock)\s*\(")
_SMT_GO_DECL_RE = re.compile(r"\s*(?:package|func)\b")
_SMT_PARAM_LIST_RE = re.compile(r"\([^)]{0,500}\)")
_SMT_PARAM_SEPARATOR_RE = re.compile(r"[,)]")
_SMT_INTEGER_MIN_RE = re.compile(r"MinInt|INT(?:\d+)?_MIN|L?LONG_MIN")
_SMT_CALL_SHAPE_RE = re.compile(r"\b\w+\s*\(")
_SMT_ASCII_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


# ---------------------------------------------------------------------------
# Domain vocabulary — study-discovered operation pairs
# ---------------------------------------------------------------------------


@dataclass
class DomainVocabulary:
    """Project-specific API names extracted from domain-model.json.

    Built from ``paired_operations`` entries discovered by study-prep's
    Layer 1 transitive wrapper analysis.  Passed to mechanical checks so
    they use project vocabulary instead of only hardcoded seed names.

    ``lock_pairs`` preserves the exact acquire→release pairing (the
    name sets alone force a lossy heuristic re-pairing downstream).
    ``nullable_returns`` / ``auth_predicates`` / ``boundary_transfers``
    are populated from the corresponding domain-model keys when the
    study loop emits them, and by target-kind vocab packs
    (:mod:`core.audit.vocab_packs`).
    ``callback_registers`` / ``callback_cancels`` carry async-callback
    registration / cancellation verbs (timer, workqueue, notifier
    shapes) from ``paired_operations`` entries with a callback-family
    ``kind`` — consumed by :mod:`core.audit.callback_lifetime`.

    Vocabulary entries may be plain strings or dicts carrying a
    ``provenance`` tier (study receipts convention: verbatim /
    mechanical / llm_summarized / llm_prior). Entries whose provenance
    is ``llm_prior`` (training memory, no on-disk evidence) are not
    consumed.
    """

    allocators: frozenset = field(default_factory=frozenset)
    deallocators: frozenset = field(default_factory=frozenset)
    lock_acquires: frozenset = field(default_factory=frozenset)
    lock_releases: frozenset = field(default_factory=frozenset)
    lock_pairs: frozenset = field(default_factory=frozenset)
    refcount_gets: frozenset = field(default_factory=frozenset)
    refcount_puts: frozenset = field(default_factory=frozenset)
    callback_registers: frozenset = field(default_factory=frozenset)
    callback_cancels: frozenset = field(default_factory=frozenset)
    security_fields: frozenset = field(default_factory=frozenset)
    nullable_returns: frozenset = field(default_factory=frozenset)
    auth_predicates: frozenset = field(default_factory=frozenset)
    boundary_transfers: frozenset = field(default_factory=frozenset)

    def merged(self, other: DomainVocabulary) -> DomainVocabulary:
        """Union of two vocabularies (learned model + target pack)."""
        return DomainVocabulary(
            allocators=self.allocators | other.allocators,
            deallocators=self.deallocators | other.deallocators,
            lock_acquires=self.lock_acquires | other.lock_acquires,
            lock_releases=self.lock_releases | other.lock_releases,
            lock_pairs=self.lock_pairs | other.lock_pairs,
            refcount_gets=self.refcount_gets | other.refcount_gets,
            refcount_puts=self.refcount_puts | other.refcount_puts,
            callback_registers=(
                self.callback_registers | other.callback_registers
            ),
            callback_cancels=self.callback_cancels | other.callback_cancels,
            security_fields=self.security_fields | other.security_fields,
            nullable_returns=self.nullable_returns | other.nullable_returns,
            auth_predicates=self.auth_predicates | other.auth_predicates,
            boundary_transfers=(
                self.boundary_transfers | other.boundary_transfers
            ),
        )

    @classmethod
    def from_domain_model(
        cls, domain_model: dict[str, Any] | None,
        target_path: str | Path | None = None,
    ) -> DomainVocabulary:
        """Build from a domain model, merged with any target-kind pack.

        ``target_path`` gates the vocab packs: when the target looks
        like a Linux kernel tree, the kernel pack supplies the kernel
        API bulk that used to be hardcoded in the checkers. Without a
        domain model AND without a matching pack this returns the empty
        vocabulary (checkers fall back to their universal seeds).
        """
        vocab = cls._from_domain_model_only(domain_model)
        if target_path is not None:
            try:
                from .vocab_packs import pack_for_target
                pack = pack_for_target(target_path)
            except Exception:
                logger.debug("vocab pack load failed", exc_info=True)
                pack = None
            if pack is not None:
                vocab = vocab.merged(pack)
        return vocab

    @classmethod
    def _from_domain_model_only(
        cls, domain_model: dict[str, Any] | None,
    ) -> DomainVocabulary:
        """Build the vocabulary from domain-model.json content.

        Every name is gated through :func:`_vocab_name` — a strict
        C-identifier grammar (mirroring api_pack_renderer._IDENT_RE).
        Domain models are LLM study output over the UNTRUSTED scanned
        repo, and vocabulary names get spliced into generated .cocci
        rules that spatch executes with allow_scripting=True; a name
        carrying SmPL/Python syntax is a code-injection payload
        (U12-F260), so anything that is not a plain identifier is
        rejected at construction, never spliced.
        """
        if not isinstance(domain_model, dict) or not domain_model:
            return cls()
        pairs = domain_model.get("paired_operations", [])
        if not isinstance(pairs, (list, tuple)):
            pairs = []

        alloc: set[str] = set()
        dealloc: set[str] = set()
        lock_acq: set[str] = set()
        lock_rel: set[str] = set()
        lock_pairs: set[tuple[str, str]] = set()
        ref_get: set[str] = set()
        ref_put: set[str] = set()
        cb_reg: set[str] = set()
        cb_cancel: set[str] = set()

        # Pair-kind aliases per vocabulary class. The study prompt
        # elicits the canonical kinds (alloc/lock/refcount/callback);
        # the aliases cover in-session-written domain models.
        _ALLOC_KINDS = ("alloc", "allocator")
        _REFCOUNT_KINDS = ("refcount",)
        _LOCK_KINDS = (
            "spinlock", "mutex", "rwlock", "rcu", "lock", "semaphore",
        )
        _CALLBACK_KINDS = (
            "callback", "register", "timer", "work", "workqueue",
            "tasklet", "hrtimer", "notifier",
        )
        _KIND_MAP: dict[str, tuple[set[str], set[str]]] = {}
        for kinds, buckets_for_kind in (
            (_ALLOC_KINDS, (alloc, dealloc)),
            (_REFCOUNT_KINDS, (ref_get, ref_put)),
            (_LOCK_KINDS, (lock_acq, lock_rel)),
            (_CALLBACK_KINDS, (cb_reg, cb_cancel)),
        ):
            for k in kinds:
                _KIND_MAP[k] = buckets_for_kind

        for pair in (pairs or []):
            if not isinstance(pair, dict) or not _entry_actionable(pair):
                continue
            acquire = pair.get("acquire", "")
            release = pair.get("release", "")
            kind = pair.get("kind", "")
            if not isinstance(kind, str):
                continue
            kind = str.lower(kind)
            if not acquire or not release:
                continue

            acq_name = _vocab_name(acquire)
            rel_name = _vocab_name(release)
            if acq_name is None or rel_name is None:
                continue

            buckets = _KIND_MAP.get(kind)
            if buckets:
                buckets[0].add(acq_name)
                buckets[1].add(rel_name)
                if buckets[0] is lock_acq:
                    # Preserve the exact pairing the study discovered.
                    lock_pairs.add((acq_name, rel_name))

        sec_fields: set[str] = set()
        for key in (
            "security_fields", "security_attributes", "sensitive_fields",
        ):
            field_entries = domain_model.get(key, [])
            if not isinstance(field_entries, (list, tuple)):
                continue
            for entry in field_entries:
                raw_name = _entry_name(entry)
                vname = _vocab_name(raw_name) if raw_name else None
                if vname:
                    sec_fields.add(vname)

        nullable: set[str] = set()
        nullable_entries = domain_model.get("nullable_returns", [])
        if not isinstance(nullable_entries, (list, tuple)):
            nullable_entries = []
        for entry in nullable_entries:
            raw_name = _entry_name(entry)
            vname = _vocab_name(raw_name) if raw_name else None
            if vname:
                nullable.add(vname)

        transfers: set[str] = set()
        transfer_entries = domain_model.get("boundary_transfers", [])
        if not isinstance(transfer_entries, (list, tuple)):
            transfer_entries = []
        for entry in transfer_entries:
            raw_name = _entry_name(entry)
            vname = _vocab_name(raw_name) if raw_name else None
            if vname:
                transfers.add(vname)

        auth: set[tuple[str, str]] = set()
        auth_entries = domain_model.get("auth_predicates", [])
        if not isinstance(auth_entries, (list, tuple)):
            auth_entries = []
        for entry in auth_entries:
            if isinstance(entry, str):
                vname = _vocab_name(entry)
                if vname:
                    auth.add((vname, "domain"))
            elif (
                isinstance(entry, dict) and entry.get("name")
                and _entry_actionable(entry)
            ):
                vname = _vocab_name(entry["name"])
                kind_label = entry.get("kind", "domain")
                if (
                    vname and isinstance(kind_label, str)
                    and _VOCAB_IDENT_RE.fullmatch(kind_label)
                ):
                    auth.add((vname, kind_label))

        return cls(
            allocators=frozenset(alloc),
            deallocators=frozenset(dealloc),
            lock_acquires=frozenset(lock_acq),
            lock_releases=frozenset(lock_rel),
            lock_pairs=frozenset(lock_pairs),
            refcount_gets=frozenset(ref_get),
            refcount_puts=frozenset(ref_put),
            callback_registers=frozenset(cb_reg),
            callback_cancels=frozenset(cb_cancel),
            security_fields=frozenset(sec_fields),
            nullable_returns=frozenset(nullable),
            auth_predicates=frozenset(auth),
            boundary_transfers=frozenset(transfers),
        )

    @property
    def has_content(self) -> bool:
        return bool(
            self.allocators or self.deallocators
            or self.lock_acquires or self.lock_releases
            or self.lock_pairs
            or self.refcount_gets or self.refcount_puts
            or self.callback_registers or self.callback_cancels
            or self.security_fields
            or self.nullable_returns or self.auth_predicates
            or self.boundary_transfers
        )


def _entry_actionable(entry: dict[str, Any]) -> bool:
    """Study receipts tier gate for vocabulary dict entries.

    ``llm_prior`` marks a claim backed only by training memory (see
    ``core.concepts.receipts``) — never consumed as vocabulary. All
    other tiers (and untiered legacy entries) pass: the mechanical
    checkers verify the actual code, so vocabulary names only direct
    attention.
    """
    return entry.get("provenance", "") != "llm_prior"


def _entry_name(entry: Any) -> str:
    """Name of a vocabulary entry — plain string or tier-carrying dict."""
    if isinstance(entry, str):
        return entry
    if isinstance(entry, dict) and entry.get("name"):
        if not _entry_actionable(entry):
            return ""
        raw_name = entry["name"]
        return raw_name if isinstance(raw_name, str) else ""
    return ""


# Strict identifier grammar for vocabulary names — mirrors
# engine/coccinelle/api_pack_renderer._IDENT_RE. Vocabulary names are
# LLM study output over the UNTRUSTED scanned repo and get spliced
# into generated .cocci text that spatch executes with
# allow_scripting=True (sweep renders shipped rules through
# engine/coccinelle/vocab_renderer); anything beyond a plain C
# identifier is a potential SmPL/Python injection payload (U12-F260:
# a crafted deallocator name PoC'd an attacker @script:python block).
_VOCAB_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")


def _vocab_name(raw: str) -> str | None:
    """Normalise + validate one vocabulary name.

    Strips a trailing ``(...)`` signature (study output convention),
    then requires the strict identifier grammar. Returns None —
    reject, never splice — for anything else.
    """
    if not isinstance(raw, str):
        return None
    name = str(raw).split("(")[0].strip()
    if not name:
        return None
    if not _VOCAB_IDENT_RE.match(name):
        logger.warning(
            "domain-model vocabulary name rejected (not a plain "
            "identifier): %r", str(raw)[:80],
        )
        return None
    return name


_EMPTY_VOCAB = DomainVocabulary()


@dataclass
class SmtSufficiencyResult:
    """Result of SMT check on guard sufficiency."""

    guard_text: str
    feasible: bool | None = None  # True=guard insufficient, False=guard sufficient
    reasoning: str = ""
    concrete_values: dict[str, str] = field(default_factory=dict)
    witness: dict[str, int] | None = None
    error: str = ""
    #: Which encoding produced the verdict (evidence-grade tag), e.g.
    #: "alloc-wrap/source-bound". Empty for the legacy per-variable
    #: and pairwise models.
    oracle: str = ""

    @property
    def guard_sufficient(self) -> bool | None:
        """True if the guard provably prevents the bug."""
        if self.feasible is None:
            return None
        return not self.feasible  # infeasible overflow = sufficient guard

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "guard_text": self.guard_text,
            "reasoning": self.reasoning,
        }
        if self.feasible is not None:
            d["feasible"] = self.feasible
            d["guard_sufficient"] = self.guard_sufficient
        if dict.__len__(self.concrete_values):
            d["concrete_values"] = dict(dict.items(self.concrete_values))
        if self.witness is not None and dict.__len__(self.witness):
            d["witness"] = dict(dict.items(self.witness))
        if str.__len__(self.error):
            d["error"] = self.error
        if str.__len__(self.oracle):
            d["oracle"] = self.oracle
        return d


@dataclass
class PathFeasibilityResult:
    """Feasibility of extracted integer constraints, not a source safety proof."""

    feasible: bool | None = None
    reasoning: str = ""
    witness: dict[str, int] | None = None
    guard_count: int = 0
    oracle_scope: str = "integer-constraints"

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"reasoning": self.reasoning, "guard_count": self.guard_count,
                             "oracle_scope": self.oracle_scope}
        if self.feasible is not None:
            d["feasible"] = self.feasible
        if self.witness is not None and dict.__len__(self.witness):
            d["witness"] = dict(dict.items(self.witness))
        return d


@dataclass
class SignedMismatchResult:
    """Result of checking signed/unsigned comparison mismatch."""

    mismatch: bool = False
    variable: str = ""
    reasoning: str = ""
    witness: dict[str, int] | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"mismatch": self.mismatch, "reasoning": self.reasoning}
        if str.__len__(self.variable):
            d["variable"] = self.variable
        if self.witness is not None and dict.__len__(self.witness):
            d["witness"] = dict(dict.items(self.witness))
        return d


# ---------------------------------------------------------------------------
# Comparison extraction
# ---------------------------------------------------------------------------

@dataclass
class BoundsConstraint:
    """A concrete bounds constraint extracted from a guard."""
    variable: str
    operator: str  # <, <=, >, >=, ==, !=
    bound_value: int
    source_text: str = ""


def _extract_bounds_constraints(
    guard: GuardCondition,
) -> list[BoundsConstraint]:
    """Extract numeric bounds constraints from a guard condition.

    Uses concrete_values for integer-atom constant resolution. Requires a
    complete supported conjunction; returns [] for unsupported source text.
    """
    from .guard_integer_constraints import integer_conjunction

    atoms = integer_conjunction(guard.text, guard.concrete_values)
    return [BoundsConstraint(var, op, value, guard.text) for var, op, value in atoms] if atoms is not None else []


# ---------------------------------------------------------------------------
# Polarity-aware constraint builder
# ---------------------------------------------------------------------------

_NEGATE_OP = {"<": ">=", "<=": ">", ">": "<=", ">=": "<", "==": "!=", "!=": "=="}

# Logical NOT that is not the first char of ``!=``.
_LOGICAL_NOT_RE = re.compile(r"!(?!=)")

# Python/word-form boolean operators (``or`` / ``not``) — same modeling
# hazard as ``||`` / ``!`` in C-family guards.
_WORD_BOOL_RE = re.compile(r"(?<![\w.])(?:or|not)(?![\w.])")


def _boolean_structure_tractable(text: str) -> bool:
    """True when the guard text is a plain conjunction of comparisons.

    The constraint extractor models a guard as the CONJUNCTION of every
    comparison it can parse.  That model is only faithful when the
    guard's boolean structure actually is a conjunction: disjunctions
    (``n == 0 || n == 1``), logical negation (``!(len < max)``), and
    ternaries select between alternatives that a flat conjunction
    cannot represent — conjoining their atoms fabricates contradictions
    (``n == 0 AND n == 1`` is UNSAT while the guard is trivially
    satisfiable).  Per the safety contract, callers must treat
    non-tractable guards as inconclusive — never as UNSAT proofs.
    """
    text = str.__str__(text)
    if "||" in text or "?" in text:
        return False
    if _LOGICAL_NOT_RE.search(text):
        return False
    return not _WORD_BOOL_RE.search(text)


def _constraints_from_guard_text(
    guard_text: str,
) -> list[BoundsConstraint] | None:
    """Conjunction atoms parsed from a raw guard text.

    Returns None unless the entire guard is a supported conjunction of
    identifier/literal comparisons. Arithmetic, partial numeric literals,
    calls and unsupported Boolean structure never contribute fragments.
    """
    from .guard_integer_constraints import integer_conjunction

    atoms = integer_conjunction(guard_text)
    return [BoundsConstraint(var, op, value, guard_text) for var, op, value in atoms] if atoms is not None else None


def _constraints_for_guard(
    guard: GuardCondition,
    *,
    respect_polarity: bool = True,
) -> list[BoundsConstraint] | None:
    """Extract constraints with polarity awareness.

    When polarity is "excluded" (sink in the else-branch) or
    "negated_guard" (early-return guard clause), the taken path
    satisfies the NEGATED condition, so the guard is negated:
    ``len < 1024`` becomes ``len >= 1024``.

    Returns ``None`` when the constraints cannot faithfully represent
    the guard:

    * any guard operand or Boolean structure lies outside the complete
      identifier/literal conjunction grammar, or
    * polarity is "excluded"/"negated_guard" and more than one atom
      was extracted —
      by De Morgan ``NOT (A AND B)`` is ``NOT A OR NOT B``, a
      disjunction; negating the atoms individually would instead
      assert ``NOT A AND NOT B``, which is strictly stronger and
      yields false "dead path" proofs.
    """
    if not _boolean_structure_tractable(guard.text):
        return None
    raw = _extract_bounds_constraints(guard)
    if not raw:
        return None  # No complete supported conjunction, never a partial proof.
    if not respect_polarity:
        return raw
    polarity = guard.polarity
    if isinstance(polarity, str):
        polarity = str.__str__(polarity)
    if polarity not in (
        "excluded", "negated_guard",
    ):
        return raw
    if len(raw) > 1 or str.__contains__(guard.text, "&&") or _SMT_AND_WORD_RE.search(guard.text):
        # Negation of a conjunction is a disjunction — not
        # representable as a constraint list.  This also covers the
        # partially-extracted case (``flag && a < 10`` extracts one
        # atom but negating it alone over-constrains).  Inconclusive.
        return None
    negated = []
    for c in raw:
        neg_op = _NEGATE_OP.get(c.operator)
        if neg_op:
            negated.append(BoundsConstraint(
                variable=c.variable, operator=neg_op,
                bound_value=c.bound_value, source_text=c.source_text,
            ))
    return negated


# ---------------------------------------------------------------------------
# Path feasibility — are all guards jointly satisfiable?
# ---------------------------------------------------------------------------

#: Unsigned re-reading widths for the typeless dead-path check. C's
#: integer promotions make sub-``int`` unsigned types compare as signed
#: ``int``, so the literal-reinterpretation flip can only occur at
#: ``unsigned int`` rank and above.
_UNSIGNED_REREAD_WIDTHS = (32, 64)

# Smallest literal that can carry an unsigned C type: C integer
# promotions keep every comparison at int rank or above, so only a
# literal above INT32_MAX can drag a signed variable's comparison to
# an unsigned type (hex/octal constants alternate signed/unsigned
# ranks; decimal constants stay signed but are width-ambiguous here).
_INT32_MAX = (1 << 31) - 1


def _var_interval_satisfiable(
    cs: list[BoundsConstraint],
    domain_hi: int | None,
) -> bool | None:
    """Exact satisfiability of ONE variable's constraint set.

    ``domain_hi`` None = the signed reading: literals as written, over
    the unbounded integers. An integer ``domain_hi`` = the unsigned
    reading at that width: the domain is ``[0, domain_hi]`` and a
    negative literal that fits the width converts to
    ``literal + domain_hi + 1`` (C usual arithmetic conversions); a
    negative literal of wider rank keeps its value (the variable
    converts to the literal's wider signed type instead).

    Returns None when an operator is outside the model.
    """
    modulus = None if domain_hi is None else domain_hi + 1
    lower = None if domain_hi is None else 0
    upper = domain_hi
    excluded: set[int] = set()
    for c in cs:
        bound = c.bound_value
        if modulus is not None and bound < 0 and bound >= -modulus:
            bound += modulus
        if c.operator in ("<", "<="):
            ub = bound - 1 if c.operator == "<" else bound
            if upper is None or ub < upper:
                upper = ub
        elif c.operator in (">", ">="):
            lb = bound + 1 if c.operator == ">" else bound
            if lower is None or lb > lower:
                lower = lb
        elif c.operator == "==":
            lower = bound if lower is None else max(lower, bound)
            upper = bound if upper is None else min(upper, bound)
        elif c.operator == "!=":
            excluded.add(bound)
        else:
            return None
    if lower is None or upper is None:
        # A half-open integer interval always outruns finitely many
        # exclusions.
        return True
    if lower > upper:
        return False
    in_range = sum(1 for value in excluded if lower <= value <= upper)
    return (upper - lower + 1) > in_range


def _var_interval_satisfiable_mixed(
    cs: list[BoundsConstraint],
    width: int,
) -> bool | None:
    """Exact satisfiability for a SIGNED ``width``-bit variable whose
    comparisons take per-literal C conversions.

    A literal above the signed maximum but inside the unsigned range
    (an ``unsigned``-typed hex constant) drags the comparison to the
    unsigned type, where the variable's negative values re-read as
    ``value + 2**width``; every other literal compares at the signed
    (or wider) type with the value as written. So one constraint set
    can mix unsigned and signed comparisons on the SAME variable —
    neither the all-signed nor the all-unsigned reading covers it.

    Returns None when an operator is outside the model.
    """
    modulus = 1 << width
    top = modulus // 2 - 1
    bottom = -(modulus // 2)
    # Split on the sign of the variable's value: the unsigned re-read
    # is the value itself for non-negatives and value + modulus for
    # negatives, making each branch pure interval arithmetic.
    for branch_lo, branch_hi, offset in (
        (0, top, 0), (bottom, -1, modulus),
    ):
        lower, upper = branch_lo, branch_hi
        excluded: set[int] = set()
        unmodeled = False
        for c in cs:
            literal = c.bound_value
            if top < literal < modulus:
                bound = literal - offset
            else:
                bound = literal
            if c.operator in ("<", "<="):
                ub = bound - 1 if c.operator == "<" else bound
                upper = min(upper, ub)
            elif c.operator in (">", ">="):
                lb = bound + 1 if c.operator == ">" else bound
                lower = max(lower, lb)
            elif c.operator == "==":
                lower = max(lower, bound)
                upper = min(upper, bound)
            elif c.operator == "!=":
                excluded.add(bound)
            else:
                unmodeled = True
                break
        if unmodeled:
            return None
        in_range = sum(1 for value in excluded if lower <= value <= upper)
        if lower <= upper and (upper - lower + 1) > in_range:
            return True
    return False


def _refutation_survives_unsigned_reading(
    constraints: list[BoundsConstraint],
) -> bool:
    """True when some variable's constraint set is unsatisfiable under
    the signed reading, every unsigned re-reading, and every mixed
    signed-variable re-reading.

    Constraints relate one variable to one integer literal, so joint
    feasibility decomposes per variable: the conjunction is dead under
    EVERY signedness assignment exactly when at least one variable is
    dead under all of its own readings. Such a variable makes the
    refutation independent of the (unknown) declared type.
    """
    per_var: dict[str, list[BoundsConstraint]] = {}
    for c in constraints:
        if not isinstance(c.variable, str) or not c.variable or type(c.bound_value) is not int:
            continue  # unmodeled — cannot certify a dead variable
        per_var.setdefault(c.variable, []).append(c)
    for cs in per_var.values():
        if _var_interval_satisfiable(cs, None) is not False:
            continue
        if all(
            _var_interval_satisfiable(cs, (1 << width) - 1) is False
            and _var_interval_satisfiable_mixed(cs, width) is False
            for width in _UNSIGNED_REREAD_WIDTHS
        ):
            return True
    return False


def check_path_feasibility(
    guards: list[GuardCondition],
) -> PathFeasibilityResult:
    """Check whether the conjunction of guard conditions is satisfiable.

    Results concern the extracted unbounded-integer constraint model.
    They do not establish C widths, conversions, or source reachability.
    Unmodeled guards prevent a SAT verdict for the complete conjunction;
    a retained subset model is diagnostic only.
    """
    from .safety_contract import assert_boost_only
    assert_boost_only("condition_smt")

    all_constraints: list[BoundsConstraint] = []
    unmodeled = 0
    for g in guards:
        cs = _constraints_for_guard(g, respect_polarity=True)
        if cs is None:
            # The complete guard is outside the supported grammar or
            # its polarity requires an unmodeled disjunction.
            # Dropping its atoms keeps the remaining conjunction a
            # weakening of the real path condition — an UNSAT on the
            # rest is still a sound infeasibility proof — but the
            # dropped guard itself never contributes atoms, so it can
            # never manufacture a false contradiction.
            unmodeled += 1
            continue
        all_constraints.extend(cs)

    if not all_constraints:
        reason = (
            "guard expression outside supported conjunction model — inconclusive"
            if unmodeled
            else "no extractable constraints"
        )
        return PathFeasibilityResult(
            feasible=None,
            reasoning=reason,
            guard_count=len(guards),
        )

    z3_result = _try_z3_path_feasibility(all_constraints)
    if z3_result is not None:
        result = PathFeasibilityResult(
            feasible=z3_result[0],
            reasoning=z3_result[1],
            witness=z3_result[2],
            guard_count=len(guards),
        )
    else:
        result = _arithmetic_path_feasibility(all_constraints, len(guards))
    if unmodeled and result.feasible is True:
        result.feasible = None
        result.reasoning = "encoded guard subset is satisfiable; unmodeled guards — inconclusive"
    # The guards are TYPELESS: a dead-path proof that needs one
    # declared-type reading of the literals is a guess about types this
    # model cannot see. A negative literal re-reads as the type maximum
    # against an unsigned variable (``x > 10 && x < -1`` is live), and
    # a literal above the signed maximum can be an unsigned-typed hex
    # constant dragging a signed variable's comparison to the unsigned
    # type (``x > 0xFFFFFFF0 && x < 5`` is live at ``int x = -1``).
    # Keep the refutation only when some variable is dead under the
    # signed reading and every unsigned and mixed re-reading.
    if result.feasible is False and any(
        type(c.bound_value) is int
        and (c.bound_value < 0 or c.bound_value > _INT32_MAX)
        for c in all_constraints
    ) and not _refutation_survives_unsigned_reading(all_constraints):
        result.feasible = None
        result.reasoning = (
            "signedness-ambiguous: the infeasibility depends on one "
            "declared-type reading of the literal(s) against typeless "
            "variables — another C reading (unsigned variable, or a "
            "large literal forcing an unsigned comparison) leaves the "
            "path live; refusing the dead-path proof"
        )
        result.witness = None
    return result


def _try_z3_path_feasibility(
    constraints: list[BoundsConstraint],
) -> tuple[bool | None, str, dict[str, int] | None] | None:
    """Z3 path feasibility check. Returns None if Z3 unavailable."""
    if not _z3_importable():
        return None
    out = _run_z3_child("path_feasibility", {
        "constraints": [asdict(c) for c in constraints],
    })
    return _verdict_tuple_from_child(out)


def _arithmetic_path_feasibility(
    constraints: list[BoundsConstraint],
    guard_count: int,
) -> PathFeasibilityResult:
    """Exact independent integer intervals and finite exclusions, without Z3.

    This has the same unbounded-integer model as the bridge's Z3 checker;
    it does not establish C widths or conversion semantics.
    """
    per_var: dict[str, list[BoundsConstraint]] = {}
    unmodeled = False
    for c in constraints:
        if not isinstance(c.variable, str) or not c.variable or type(c.bound_value) is not int:
            unmodeled = True
            continue
        per_var.setdefault(c.variable, []).append(c)

    witness = {}
    for var, cs in per_var.items():
        lower: int | None = None
        upper: int | None = None
        excluded = set()
        for c in cs:
            if c.operator in ("<", "<="):
                ub = c.bound_value - 1 if c.operator == "<" else c.bound_value
                if upper is None or ub < upper:
                    upper = ub
            elif c.operator in (">", ">="):
                lb = c.bound_value + 1 if c.operator == ">" else c.bound_value
                if lower is None or lb > lower:
                    lower = lb
            elif c.operator == "==":
                lower = c.bound_value if lower is None else max(lower, c.bound_value)
                upper = c.bound_value if upper is None else min(upper, c.bound_value)
            elif c.operator == "!=":
                excluded.add(c.bound_value)
            else:
                unmodeled = True
        if lower is not None and upper is not None and lower > upper:
            return PathFeasibilityResult(
                feasible=False,
                reasoning=f"integer-constraint model: {var} requires empty interval [{lower}, {upper}]",
                guard_count=guard_count,
            )
        value = lower if lower is not None else upper if upper is not None else 0
        direction = -1 if lower is None and upper is not None else 1
        while value in excluded:
            value += direction
        if upper is not None and value > upper:
            return PathFeasibilityResult(
                feasible=False,
                reasoning=f"integer-constraint model: every value for {var} in [{lower}, {upper}] is excluded",
                guard_count=guard_count,
            )
        witness[var] = value

    return PathFeasibilityResult(
        feasible=None if unmodeled or not per_var else True,
        reasoning="unsupported integer constraints — inconclusive" if unmodeled or not per_var else "integer-constraint model is feasible with a checked assignment",
        witness=None if unmodeled or not per_var else witness,
        guard_count=guard_count,
    )


# ---------------------------------------------------------------------------
# Signed/unsigned mismatch detection
# ---------------------------------------------------------------------------


# Unsigned C/kernel integer type names (beyond the ``unsigned`` keyword).
_UNSIGNED_TYPE_NAMES = frozenset({
    "size_t", "uintptr_t",
    "u8", "u16", "u32", "u64",
    "__u8", "__u16", "__u32", "__u64",
    "uint8_t", "uint16_t", "uint32_t", "uint64_t",
})

_SIGNED_TYPE_NAMES = frozenset({
    "int", "long", "short", "char", "long long",
    "ssize_t", "off_t", "loff_t", "ptrdiff_t",
    "s8", "s16", "s32", "s64",
    "__s8", "__s16", "__s32", "__s64",
    "int8_t", "int16_t", "int32_t", "int64_t",
})


def declared_signedness(var_name: str, source: str) -> bool | None:
    """Signedness of ``var_name``'s declared type in ``source``.

    Returns True (unsigned), False (signed), or None when no
    declaration is found or plain char lacks target signedness context.
    Only lexically admitted visible code supplies declarations. Incomplete
    literals/comments or unnormalised translation spellings return None.
    Recognized declarations must all resolve to the same sign. This API
    has no use location: it does not resolve scopes or unknown type aliases.
    The caller must treat None as unknown, not guess; existing consumer
    policy may then allow operator votes previously suppressed by type.
    """
    if not source or not var_name:
        return None
    from core.smt_solver.call_arguments import mask_non_code

    visible, complete = mask_non_code(source)
    if not complete:
        return None
    # Consume the complete builtin token run independently of the variable
    # suffix. A malformed run cannot backtrack into a misleading final int.
    builtin = r"(?:signed|unsigned|int|long|short|char|float|double|void|_Bool|bool|const|volatile)\b"
    type_re = re.compile(
        rf"\b({builtin}(?:\s+{builtin})*"
        r"|[su]?int(?:8|16|32|64)_t"
        r"|__[su](?:8|16|32|64)"
        r"|[su](?:8|16|32|64)"
        r"|size_t|ssize_t|off_t|loff_t|uintptr_t|ptrdiff_t)\b",
    )
    declaration = re.compile(r"\s+(?:\*+\s*)?" + re.escape(var_name) + r"\b")
    signs: set[bool] = set()
    for match in type_re.finditer(visible):
        if declaration.match(visible, match.end()) is None:
            # Extend only a complete statement-anchored scalar builtin list.
            # The legacy first-declarator path above keeps its old behavior.
            begin = match.start()
            while begin and visible[begin - 1].isspace():
                begin -= 1
            if begin and visible[begin - 1] not in ";{}":
                continue
            if not all(token in {"signed", "unsigned", "int", "long", "short", "char",
                                 "const", "volatile"}
                       for token in match.group(1).split()):
                continue
            end = visible.find(";", match.end(), match.end() + 4097)
            if end < 0:
                continue
            fields = visible[match.end():end].split(",")
            if not 2 <= len(fields) <= 16:
                continue
            names = []
            for field in fields:
                scalar = re.fullmatch(
                    r"\s*([A-Za-z_][A-Za-z_0-9]*)(?:\s*=\s*[+-]?(?:0|[1-9][0-9]*))?\s*",
                    field,
                )
                if scalar is None:
                    break
                names.append(scalar.group(1))
            if len(names) != len(fields) or len(set(names)) != len(names) or var_name not in names:
                continue
        tokens = [token for token in match.group(1).split()
                  if token not in {"const", "volatile"}]
        if not tokens:
            return None  # qualifiers alone do not declare a known integer type
        type_str = " ".join(tokens)
        if all(token in {"signed", "unsigned", "int", "long", "short", "char"}
               for token in tokens):
            signed_count, unsigned_count = tokens.count("signed"), tokens.count("unsigned")
            ints, longs = tokens.count("int"), tokens.count("long")
            shorts, chars = tokens.count("short"), tokens.count("char")
            if (signed_count + unsigned_count > 1 or ints > 1 or longs > 2
                    or shorts > 1 or chars > 1
                    or (chars and (ints or longs or shorts)) or (shorts and longs)):
                return None
            if chars and not (signed_count or unsigned_count):
                return None
            signs.add(bool(unsigned_count))
        elif type_str in _UNSIGNED_TYPE_NAMES:
            signs.add(True)
        elif type_str in _SIGNED_TYPE_NAMES:
            signs.add(False)
        else:
            return None
        if len(signs) > 1:
            return None
    return signs.pop() if signs else None


def check_signed_mismatch(
    guard: GuardCondition,
    *,
    var_is_unsigned: bool | None = None,
    comparison_is_signed: bool | None = None,
    bit_width: int = 32,
    source: str = "",
) -> SignedMismatchResult:
    """Check an explicitly supplied signed-comparison/unsigned-use model.

    An unsigned declaration does not establish signed comparison semantics:
    a plain unsigned comparison with a small integer bound stays unsigned.
    The caller must separately establish comparison_is_signed=True. Source
    type lookup alone never grants that assumption. Cast/promotion binding
    and source reachability are outside this legacy model.

    Every polarity-adjusted guard atom participates in the query, and every
    returned assignment is replayed against that complete conjunction.
    """
    from .safety_contract import assert_boost_only
    assert_boost_only("condition_smt")

    if comparison_is_signed is not True:
        return SignedMismatchResult(reasoning="signed comparison semantics not established — no mismatch claim")
    if var_is_unsigned is not None and type(var_is_unsigned) is not bool:
        return SignedMismatchResult(reasoning="unsigned-use flag must be a boolean — no mismatch claim")
    if var_is_unsigned is False:
        return SignedMismatchResult(reasoning="variable is signed — no mismatch")
    if type(bit_width) is not int or not 1 <= bit_width <= 64:
        return SignedMismatchResult(reasoning="unsupported comparison width — no mismatch claim")
    constraints = _constraints_for_guard(guard)
    limit = 1 << (bit_width - 1)
    if not constraints or any(not -limit <= c.bound_value < limit for c in constraints):
        return SignedMismatchResult(reasoning="complete guard model unavailable — no mismatch claim")

    for c in constraints:
        unsigned: bool | None = var_is_unsigned
        if unsigned is None:
            unsigned = declared_signedness(c.variable, source)
        if unsigned is not True or c.operator not in ("<", "<=") or c.bound_value < 0:
            continue
        native = _try_z3_signed_mismatch(c.variable, c.operator, c.bound_value, bit_width, constraints)
        if native is not None:
            if type(native.mismatch) is not bool or (native.mismatch and native.variable != c.variable):
                return SignedMismatchResult(reasoning="malformed comparison result — no mismatch claim")
            if native.mismatch and not _mismatch_witness_valid(native.witness, c.variable, c.bound_value, bit_width, constraints):
                return SignedMismatchResult(reasoning="comparison witness failed replay — no mismatch claim")
            if native.mismatch:
                return native
            continue
        # Independent exact-integer fallback for the same finite signed
        # domain. Retain every guard atom rather than inventing -1.
        variables = {atom.variable for atom in constraints}
        domains = [BoundsConstraint(var, op, value) for var in variables
                   for op, value in ((">=", -limit), ("<", limit))]
        candidate = _arithmetic_path_feasibility(
            constraints + domains + [BoundsConstraint(c.variable, "<", 0)], 1,
        )
        if candidate.feasible is True and _mismatch_witness_valid(
            candidate.witness, c.variable, c.bound_value, bit_width, constraints,
        ):
            return SignedMismatchResult(
                mismatch=True, variable=c.variable, witness=candidate.witness,
                reasoning="explicit signed-comparison model admits a negative value with a larger unsigned interpretation",
            )
    return SignedMismatchResult(reasoning="no mismatch demonstrated in the supplied comparison model")


def _mismatch_witness_valid(witness, variable, bound, bit_width, constraints):
    """Replay finite signed values and every guard without native completion."""
    import operator
    comparisons = {"<": operator.lt, "<=": operator.le, ">": operator.gt,
                   ">=": operator.ge, "==": operator.eq, "!=": operator.ne}
    limit = 1 << (bit_width - 1)
    if not isinstance(witness, dict) or set(witness) != {c.variable for c in constraints} | {variable}:
        return False
    if any(type(value) is not int or not -limit <= value < limit for value in witness.values()):
        return False
    if witness[variable] >= 0 or witness[variable] % (1 << bit_width) <= bound:
        return False
    return all(c.operator in comparisons and comparisons[c.operator](witness[c.variable], c.bound_value)
               for c in constraints)


def _try_z3_signed_mismatch(
    variable: str,
    operator: str,
    bound: int,
    bit_width: int,
    constraints: list[BoundsConstraint] | None = None,
) -> SignedMismatchResult | None:
    """Z3 check for signed/unsigned mismatch. Returns None if Z3 unavailable."""
    if not _z3_importable():
        return None
    out = _run_z3_child("signed_mismatch", {
        "variable": variable,
        "operator": operator,
        "bound": bound,
        "bit_width": bit_width,
        "constraints": [asdict(c) for c in constraints] if constraints is not None else None,
    })
    return _result_from_child(SignedMismatchResult, out)


# ---------------------------------------------------------------------------
# Off-by-one detection
# ---------------------------------------------------------------------------


def check_off_by_one(
    sink_guard: SinkGuard,
    *,
    buffer_size: int | None = None,
    copies_null_terminator: bool = True,
) -> list[SmtSufficiencyResult]:
    """Detect off-by-one when guard allows exactly buffer_size but sink appends.

    This is a potential strncat length-bound issue, not a source defect
    proof: actual writes also depend on string lengths and destination
    position. strncpy does not append a byte beyond its count. Candidate
    length assignments must satisfy the complete supplied guard model.
    """
    from .safety_contract import assert_boost_only
    assert_boost_only("condition_smt")

    if type(buffer_size) is not int or buffer_size < 0 or copies_null_terminator is not True:
        return []

    null_term_sinks = frozenset({
        "strncat",
    })
    api_base = sink_guard.sink_api.split(".")[-1] if "." in sink_guard.sink_api else sink_guard.sink_api
    if api_base not in null_term_sinks:
        return []

    all_constraints = []
    for reaching_guard in sink_guard.guards:
        modeled = _constraints_for_guard(reaching_guard)
        if modeled is None:
            return []
        all_constraints.extend(modeled)

    results: list[SmtSufficiencyResult] = []
    for guard in sink_guard.guards:
        if not guard.resolvable or not guard.concrete_values:
            continue
        constraints = _constraints_for_guard(guard, respect_polarity=True)
        if constraints is None:
            # Unmodelable boolean structure — an atom pulled out of a
            # disjunction may not actually gate the sink.
            continue
        for c in constraints:
            if not ((c.operator == "<=" and c.bound_value == buffer_size)
                    or (c.operator == "<" and c.bound_value == buffer_size + 1)):
                continue
            candidate = _arithmetic_path_feasibility(
                all_constraints + [BoundsConstraint(c.variable, "==", buffer_size)], 1,
            )
            if candidate.feasible is not True:
                continue
            if c.operator == "<=" and c.bound_value == buffer_size:
                results.append(SmtSufficiencyResult(
                    guard_text=guard.text,
                    feasible=True,
                    reasoning=(
                        f"potential off-by-one: guard model permits {c.variable}={c.bound_value} "
                        f"but {api_base} writes up to {c.bound_value}+1 bytes "
                        f"(null terminator) into {buffer_size}-byte buffer"
                    ),
                    concrete_values=guard.concrete_values,
                    witness=candidate.witness,
                ))
            elif c.operator == "<" and c.bound_value == buffer_size + 1:
                results.append(SmtSufficiencyResult(
                    guard_text=guard.text,
                    feasible=True,
                    reasoning=(
                        f"potential off-by-one: guard model permits {c.variable}={c.bound_value - 1} "
                        f"but {api_base} writes up to {c.bound_value} bytes "
                        f"(null terminator) into {buffer_size}-byte buffer"
                    ),
                    concrete_values=guard.concrete_values,
                    witness=candidate.witness,
                ))
    return results


# ---------------------------------------------------------------------------
# SMT sufficiency check
# ---------------------------------------------------------------------------


def _check_guard_sufficiency(
    sink_guard: SinkGuard,
    *,
    buffer_size: int | None = None,
    sink_context: dict[str, Any] | None = None,
    size_signedness: str | None = None,
) -> list[SmtSufficiencyResult]:
    """Check whether guard conditions are sufficient via SMT.

    For each resolvable guard with concrete values, formulates a query:
    "Can the constrained variable still violate the safety property?"

    Args:
        sink_guard: The guard set to check.
        buffer_size: Known buffer size for overflow sinks (from allocation).
        sink_context: Additional context (e.g., from annotations).
        size_signedness: Declared signedness of the sink's size argument
            when a source oracle proved it ("signed"/"unsigned"), else
            None. Governs whether the model's negative-to-huge length
            conversion range is real, excluded, or undecidable.

    Returns:
        List of SMT results, one per resolvable guard.
    """
    from .safety_contract import assert_boost_only
    assert_boost_only("condition_smt")

    results: list[SmtSufficiencyResult] = []

    # Which variables actually feed the sink's size argument. None =
    # binding unknown (old extractions, unparsable call) — the checks
    # below may still flag insufficiency but must not mint a
    # "sufficient" proof about variables never tied to the sink.
    size_idents = _sink_size_identifiers(
        sink_guard.sink_api, getattr(sink_guard, "sink_args", None),
    )
    # The raw size-argument expression text(s) — the source-bound
    # oracles encode the actual arithmetic the sink computes, instead
    # of reasoning about each variable in isolation.
    size_exprs = _sink_size_expressions(
        sink_guard.sink_api, getattr(sink_guard, "sink_args", None),
    )

    for guard in sink_guard.guards:
        constraints = _constraints_for_guard(guard, respect_polarity=True)
        if constraints is None and not (guard.resolvable and guard.concrete_values):
            # Unresolved guards (the tree-sitter extractions carry no
            # constant resolution) are analyzed only when their text
            # already forms a complete literal conjunction; otherwise
            # the text may simply contain unresolved constants, which
            # is the absence of an analysis, not boolean structure
            # worth reporting.
            continue
        if constraints is None:
            # Boolean structure (||/!/ternary or negated conjunction)
            # the conjunctive model cannot represent.  A "sufficient"
            # verdict computed from conjoined atoms would falsely
            # assume every disjunct holds — honest verdict is
            # inconclusive (no mechanical effect).
            results.append(SmtSufficiencyResult(
                guard_text=guard.text,
                feasible=None,
                reasoning=(
                    "guard expression outside supported conjunction model "
                    "— sufficiency inconclusive"
                ),
                concrete_values=guard.concrete_values,
            ))
            continue
        if not constraints:
            continue

        checked = constraints
        if size_signedness == "unsigned" and size_idents:
            # The size argument's declared type is proven unsigned: its
            # value can never be negative, so the negative-to-huge
            # conversion range is excluded exactly. The bound rides as
            # an ordinary constraint on already-constrained variables
            # only — it must never widen the modeled variable set.
            constrained = {c.variable for c in constraints}
            checked = constraints + [
                BoundsConstraint(ident, ">=", 0, "declared unsigned")
                for ident in size_idents if ident in constrained
            ]

        result = _check_constraints_vs_safety(
            constraints=checked,
            guard=guard,
            buffer_size=buffer_size,
            sink_api=sink_guard.sink_api,
            sink_context=sink_context,
            size_idents=size_idents,
            size_exprs=size_exprs,
        )
        if (result.feasible is True and size_signedness is None
                and not (guard.resolvable and guard.concrete_values)):
            # Unresolved-lane guards carry no value types. A violation
            # witness in the non-negative range holds under either
            # signedness; one needing a negative value is real only for
            # a signed declaration, which is unproven here — so it is
            # not evidence, and the honest verdict is inconclusive.
            witness = result.witness
            if witness is None or any(
                not isinstance(value, int) or value < 0
                for value in witness.values()
            ):
                result = SmtSufficiencyResult(
                    guard_text=result.guard_text,
                    feasible=None,
                    reasoning=(
                        "violation witness requires a negative value whose "
                        "reinterpretation depends on the size argument's "
                        "declared signedness, which is underived — "
                        "sufficiency inconclusive"
                    ),
                    concrete_values=guard.concrete_values,
                )
        results.append(result)

    return results


def _check_constraints_vs_safety(
    constraints: list[BoundsConstraint],
    guard: GuardCondition,
    buffer_size: int | None,
    sink_api: str,
    sink_context: dict[str, Any] | None,
    size_idents: list[str] | None = None,
    size_exprs: list[str] | None = None,
) -> SmtSufficiencyResult:
    """Check if constraints are sufficient for the safety property.

    For buffer overflow sinks: can the constrained length still exceed
    the buffer size?
    """
    # Try Z3 first
    z3_result = _try_z3_check(
        constraints, buffer_size, sink_api, size_idents, size_exprs,
    )
    if z3_result is not None:
        witness = z3_result[2] if len(z3_result) > 2 else None
        oracle = z3_result[3] if len(z3_result) > 3 else ""
        return SmtSufficiencyResult(
            guard_text=guard.text,
            feasible=z3_result[0],
            reasoning=z3_result[1],
            concrete_values=guard.concrete_values,
            witness=witness,
            oracle=oracle,
        )

    # Fallback: simple arithmetic reasoning
    return _arithmetic_check(constraints, guard, buffer_size, sink_api,
                             size_idents, size_exprs)


def _try_z3_check(
    constraints: list[BoundsConstraint],
    buffer_size: int | None,
    sink_api: str,
    size_idents: list[str] | None = None,
    size_exprs: list[str] | None = None,
) -> tuple | None:
    """Try Z3 SMT check. Returns None if Z3 unavailable.

    Runs in a forked subprocess so Z3 assertion failures (segfaults in
    the C++ core) don't kill the parent process.
    """
    if not _z3_importable():
        return None
    out = _run_z3_child("guard_sufficiency", {
        "constraints": [asdict(c) for c in constraints],
        "buffer_size": buffer_size,
        "sink_api": sink_api,
        "size_idents": size_idents,
        "size_exprs": size_exprs,
    })
    return _verdict_tuple_from_child(out)


def _z3_importable() -> bool:
    """True when the z3 package is installed (child would import it)."""
    try:
        import importlib.util
        return importlib.util.find_spec("z3") is not None
    except ImportError:
        return False


def _run_z3_child(tag: str, args: dict[str, Any], *, timeout: int = 10):
    """Run one Z3 check in an isolated child over the JSON protocol.

    One parameterised runner for every ``_try_z3_*`` wrapper — the
    request is ``{"tag": ..., "args": {...}}``, dispatched child-side
    by :func:`_z3_dispatch_json`. Returns the decoded JSON result or
    ``None`` on any child failure (crash-isolation semantics unchanged
    from the former pickle runners).
    """
    from .subproc_json import run_json_child
    return run_json_child(
        "core.audit.condition_smt:_z3_dispatch_json",
        {"tag": tag, "args": args},
        env=_z3_child_env(),
        timeout=timeout,
        label=f"z3:{tag}",
    )


def _result_from_child(cls, out):
    """Rebuild a result dataclass from the child's JSON dict, or None."""
    if not isinstance(out, dict):
        return None
    try:
        payload = dict(dict.items(out))
        for result_field in dataclass_fields(cls):
            value = payload.get(result_field.name, result_field.default)
            if type(result_field.default) is bool and type(value) is not bool:
                return None
            if type(result_field.default) is int and type(value) is not int:
                return None
            if type(result_field.default) is str and not isinstance(value, str):
                return None
            if (
                result_field.name == "witness"
                and value is not None
                and not isinstance(value, dict)
            ):
                return None
            if (
                result_field.name == "solver_status"
                and value is not None
                and not isinstance(value, str)
            ):
                return None
            if result_field.name == "bypassed_checks" and result_field.name in payload:
                if not isinstance(value, list) or any(
                    not isinstance(item, str) for item in list.__iter__(value)
                ):
                    return None
        return cls(**payload)
    except TypeError:
        logger.debug(
            "z3 child returned unexpected fields for %s", cls.__name__,
        )
        return None


def _verdict_tuple_from_child(
    out,
) -> tuple | None:
    """Rebuild a (verdict, reasoning, witness[, oracle]) tuple from
    child JSON.

    ``verdict`` may be ``None`` — an inconclusive check (no sufficiency
    model applies, insufficient variables) that must produce neither a
    "guard sufficient" nor a "guard insufficient" claim. The optional
    fourth element is the evidence-grade oracle tag; a malformed tag
    degrades to the untagged tuple, never to a different verdict.
    """
    if not isinstance(out, list) or list.__len__(out) not in (3, 4):
        return None
    out = list.copy(out)
    verdict, reasoning, witness = out[0], out[1], out[2]
    if verdict is not None and not isinstance(verdict, bool):
        return None
    if not isinstance(reasoning, str):
        return None
    if witness is not None and not isinstance(witness, dict):
        witness = None
    if len(out) == 4 and isinstance(out[3], str) and str.__len__(out[3]):
        return (verdict, reasoning, witness, out[3])
    return (verdict, reasoning, witness)


def _z3_child_env() -> dict:
    """Safe non-LLM environment for the SMT worker broker.

    Retain a pinned RAPTOR_DIR for caller compatibility. The broker strips
    framework markers and the worker resolves imports from its own file.
    User-site dependencies are admitted explicitly after confinement.
    """
    from core.config import RaptorConfig, pin_raptor_dir
    return RaptorConfig.strip_llm_env_vars(
        pin_raptor_dir(RaptorConfig.get_safe_env()))


_BUFFER_COPY_SINKS = frozenset({
    "memcpy", "memmove", "strncpy", "strncat", "bcopy",
    "copy_from_user", "copy_to_user", "wmemcpy",
    "CopyMemory", "RtlCopyMemory",
})

#: Zero-based position(s) of the size argument per modelled sink. All
#: the buffer-copy sinks above take the copy length third; calloc
#: multiplies its first two arguments; realloc sizes with its second.
_SIZE_ARG_POSITIONS: dict[str, tuple[int, ...]] = {
    **{name: (2,) for name in _BUFFER_COPY_SINKS},
    "malloc": (0,), "kmalloc": (0,), "kzalloc": (0,),
    "calloc": (0, 1), "realloc": (1,),
}

#: Tokens in a size expression that are C vocabulary, not variables.
_SIZE_IDENT_NOISE = frozenset({
    "sizeof", "struct", "union", "enum", "const", "volatile",
    "signed", "unsigned", "char", "short", "int", "long", "float",
    "double", "void", "size_t", "ssize_t",
    "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "int8_t", "int16_t", "int32_t", "int64_t",
})

_SIZE_IDENT_RE = re.compile(r"[A-Za-z_]\w*")


def _sink_size_identifiers(
    sink_api: str,
    sink_args: list[str] | None,
) -> list[str] | None:
    """Variable identifiers inside the sink call's size argument(s).

    ``None`` means the binding is UNKNOWN (no captured arguments, an
    unmodelled sink, or a call shape that doesn't match the sink's
    arity) — a sufficiency proof must not be minted without it. An
    empty list means the size argument(s) carry no variables at all
    (literal sizes), which the guard model equally cannot rule on.
    """
    if not sink_args:
        return None
    api_base = (
        sink_api.rsplit(".", maxsplit=1)[-1] if "." in sink_api
        else sink_api
    )
    positions = _SIZE_ARG_POSITIONS.get(api_base)
    if positions is None:
        return None
    if len(sink_args) <= max(positions):
        return None
    idents: list[str] = []
    for pos in positions:
        if not isinstance(sink_args[pos], str):
            return None
        expr = sink_args[pos]
        # sizeof(...) is a compile-time constant whose tokens are type
        # names, not runtime variables — strip innermost-first so
        # ``n * sizeof(struct item)`` binds to ``n`` alone.
        prev = None
        while prev != expr:
            prev = expr
            expr = re.sub(r"sizeof\s*\([^()]*\)", "", expr)
        for token in _SIZE_IDENT_RE.findall(expr):
            if token not in _SIZE_IDENT_NOISE and token not in idents:
                idents.append(token)
    return idents


def _sink_size_expressions(
    sink_api: str,
    sink_args: list[str] | None,
) -> list[str] | None:
    """Raw size-argument expression text(s) of the sink call.

    Same ``None`` semantics as :func:`_sink_size_identifiers` — the
    binding is unknown.  The texts feed the source-bound oracles, which
    encode the arithmetic the sink actually computes rather than each
    variable in isolation.
    """
    if not sink_args:
        return None
    api_base = (
        sink_api.rsplit(".", maxsplit=1)[-1] if "." in sink_api
        else sink_api
    )
    positions = _SIZE_ARG_POSITIONS.get(api_base)
    if positions is None:
        return None
    if len(sink_args) <= max(positions):
        return None
    exprs: list[str] = []
    for pos in positions:
        if not isinstance(sink_args[pos], str):
            return None
        exprs.append(sink_args[pos])
    return exprs


# ---------------------------------------------------------------------------
# Source-bound size-expression model
# ---------------------------------------------------------------------------

#: Atom budget for the source-bound size-expression encoder.  Each atom
#: (variable, integer literal, sizeof term) widens the exact bitvector
#: domain by 64 bits; the cap bounds solver cost and makes the parser
#: decline pathological expressions instead of guessing.
_SIZE_EXPR_MAX_ATOMS = 6

#: Upper bound (exclusive) assumed for sizeof(...) terms: a type's size
#: is at least 1 and fits comfortably in 32 bits.  Stated in verdict
#: reasoning whenever a sizeof atom participates.
_SIZEOF_ATOM_MAX = 1 << 32

#: Token budget for the size-expression parser.  The recursive-descent
#: parser runs in the audit process itself, so unbounded nesting from a
#: hostile repo (``((((…n…))))``) must be declined BEFORE descent — a
#: RecursionError here would crash the audit, not a sandboxed child.
#: 64 tokens is far beyond any expression the atom budget could accept.
_SIZE_EXPR_MAX_TOKENS = 64

_SIZE_EXPR_TOKEN_RE = re.compile(
    r"\s*(?:"
    r"(?P<sizeof>sizeof\s*\([\w \t*\[\]]*?\))"
    r"|(?P<num>0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*)"
    r"|(?P<ident>[A-Za-z_]\w*)"
    r"|(?P<op>[+*()])"
    r")"
)


def _tokenize_size_expr(text: str) -> list[tuple[str, Any]] | None:
    """Tokenize a size expression; ``None`` declines unsupported input.

    Supported vocabulary: identifiers, integer literals (decimal / hex,
    optional ``uUlL`` suffixes), ``sizeof(...)`` terms, ``+``, ``*``
    and parentheses.  Anything else — casts, shifts, subtraction,
    division, calls, type words outside a sizeof — declines the whole
    expression: the wrap model must not guess at arithmetic it cannot
    represent exactly.  The sizeof interior admits only word characters,
    spaces/tabs, ``*`` and ``[]`` — the normalised text becomes witness
    keys and verdict reasoning, so control bytes from a hostile repo
    must never pass.
    """
    tokens: list[tuple[str, Any]] = []
    pos = 0
    while pos < len(text):
        m = _SIZE_EXPR_TOKEN_RE.match(text, pos)
        if m is None:
            if not text[pos:].strip():
                break
            return None
        pos = m.end()
        if m.lastgroup == "sizeof":
            tokens.append(("sizeof", " ".join(m.group("sizeof").split())))
        elif m.lastgroup == "num":
            try:
                value = int(m.group("num").rstrip("uUlL"), 0)
            except ValueError:
                return None
            if not 0 <= value < (1 << 64):
                return None
            tokens.append(("const", value))
        elif m.lastgroup == "ident":
            name = m.group("ident")
            if name in _SIZE_IDENT_NOISE:
                # A type word outside sizeof(...) means a cast or a
                # declaration shape the grammar does not model.
                return None
            tokens.append(("var", name))
        else:
            tokens.append(("op", m.group("op")))
    return tokens or None


def _parse_size_expr(text: str) -> tuple | None:
    """Parse a size expression into the wrap model's AST, or ``None``.

    AST nodes: ``("const", int)``, ``("var", name)``,
    ``("sizeof", text)``, ``("add", [nodes])``, ``("mul", [nodes])``.
    Declines (returns ``None``) on unsupported tokens, trailing input,
    more than ``_SIZE_EXPR_MAX_TOKENS`` tokens (bounds parser
    recursion), or more than ``_SIZE_EXPR_MAX_ATOMS`` atoms.
    """
    if not isinstance(text, str):
        return None
    tokens = _tokenize_size_expr(text)
    if tokens is None:
        return None
    if len(tokens) > _SIZE_EXPR_MAX_TOKENS:
        return None
    node, rest = _parse_size_sum(tokens)
    if node is None or rest:
        return None
    if _size_expr_atoms(node) > _SIZE_EXPR_MAX_ATOMS:
        return None
    return node


def _parse_size_sum(
    tokens: list[tuple[str, Any]],
) -> tuple[tuple | None, list[tuple[str, Any]]]:
    node, rest = _parse_size_product(tokens)
    if node is None:
        return None, tokens
    terms = [node]
    while rest and rest[0] == ("op", "+"):
        nxt, rest2 = _parse_size_product(rest[1:])
        if nxt is None:
            return None, tokens
        terms.append(nxt)
        rest = rest2
    return (terms[0] if len(terms) == 1 else ("add", terms)), rest


def _parse_size_product(
    tokens: list[tuple[str, Any]],
) -> tuple[tuple | None, list[tuple[str, Any]]]:
    node, rest = _parse_size_atom(tokens)
    if node is None:
        return None, tokens
    factors = [node]
    while rest and rest[0] == ("op", "*"):
        nxt, rest2 = _parse_size_atom(rest[1:])
        if nxt is None:
            return None, tokens
        factors.append(nxt)
        rest = rest2
    return (factors[0] if len(factors) == 1 else ("mul", factors)), rest


def _parse_size_atom(
    tokens: list[tuple[str, Any]],
) -> tuple[tuple | None, list[tuple[str, Any]]]:
    if not tokens:
        return None, tokens
    kind, value = tokens[0]
    if (kind, value) == ("op", "("):
        node, rest = _parse_size_sum(tokens[1:])
        if node is None or not rest or rest[0] != ("op", ")"):
            return None, tokens
        return node, rest[1:]
    if kind in ("const", "var", "sizeof"):
        return (kind, value), tokens[1:]
    return None, tokens


def _size_expr_atoms(node: tuple) -> int:
    """Number of atom leaves in a parsed size expression."""
    if node[0] in ("add", "mul"):
        return sum(_size_expr_atoms(child) for child in node[1])
    return 1


def _size_expr_vars(node: tuple) -> set[str]:
    """Variable names appearing in a parsed size expression."""
    if node[0] in ("add", "mul"):
        out: set[str] = set()
        for child in node[1]:
            out |= _size_expr_vars(child)
        return out
    return {node[1]} if node[0] == "var" else set()


def _size_expr_sizeofs(node: tuple) -> list[str]:
    """Unique sizeof(...) token texts, in first-appearance order."""
    if node[0] in ("add", "mul"):
        out: list[str] = []
        for child in node[1]:
            for text in _size_expr_sizeofs(child):
                if text not in out:
                    out.append(text)
        return out
    return [node[1]] if node[0] == "sizeof" else []


def _size_expr_value(
    node: tuple,
    var_values: dict[str, int],
    sizeof_values: dict[str, int],
) -> int:
    """Replay a parsed size expression over exact Python integers.

    Atom semantics: every atom is an unsigned 64-bit quantity; the
    arithmetic itself never wraps (the witness question is whether the
    exact value reaches 2**64).
    """
    if node[0] == "const":
        return node[1]
    if node[0] == "var":
        return var_values[node[1]]
    if node[0] == "sizeof":
        return sizeof_values[node[1]]
    values = [
        _size_expr_value(child, var_values, sizeof_values)
        for child in node[1]
    ]
    if node[0] == "add":
        return sum(values)
    product = 1
    for v in values:
        product *= v
    return product


def _size_expr_encode(
    node: tuple,
    width: int,
    var_bvs: dict[str, Any],
    sizeof_bvs: dict[str, Any],
    z3_mod: Any,
) -> Any:
    """Encode a parsed size expression as a width-bit Z3 bitvector.

    ``width`` must be at least ``64 * atoms + atoms`` so the exact
    (unwrapped) value of the expression always fits — the wide domain
    has no overflow of its own.
    """
    if node[0] == "const":
        return z3_mod.BitVecVal(node[1], width)
    if node[0] == "var":
        return z3_mod.ZeroExt(width - 64, var_bvs[node[1]])
    if node[0] == "sizeof":
        return z3_mod.ZeroExt(width - 64, sizeof_bvs[node[1]])
    parts = [
        _size_expr_encode(child, width, var_bvs, sizeof_bvs, z3_mod)
        for child in node[1]
    ]
    expr = parts[0]
    for part in parts[1:]:
        expr = expr + part if node[0] == "add" else expr * part
    return expr


def _z3_dispatch(
    constraints: list[BoundsConstraint],
    buffer_size: int | None,
    sink_api: str,
    size_idents: list[str] | None = None,
    size_exprs: list[str] | None = None,
) -> tuple | None:
    """Route to the appropriate Z3 check."""
    alloc_sinks = {
        "malloc", "calloc", "realloc", "kmalloc", "kzalloc",
    }
    if size_idents is not None and (
        not isinstance(size_idents, list)
        or not all(isinstance(s, str) for s in size_idents)
    ):
        # The JSON child protocol carries this field — a malformed
        # value means the binding is unknown, never a free pass.
        size_idents = None
    if size_exprs is not None and (
        not isinstance(size_exprs, list)
        or not all(isinstance(s, str) for s in size_exprs)
    ):
        # Same doctrine as size_idents — malformed means unknown.
        size_exprs = None

    api_base = sink_api.rsplit(".", maxsplit=1)[-1] if "." in sink_api else sink_api

    if api_base in _BUFFER_COPY_SINKS and buffer_size is not None:
        return _z3_overflow_check(
            constraints, buffer_size, size_idents, size_exprs, api_base,
        )
    if api_base in alloc_sinks:
        return _z3_alloc_overflow_check(constraints, size_idents, size_exprs)

    return _z3_consistency_check(constraints)


_OVERFLOW_BV_WIDTH = 64


def _signed_guard_bounds_fit(constraints: list[BoundsConstraint]) -> bool:
    """Do not silently reduce mathematical guard bounds modulo 2**64."""
    limit = 1 << (_OVERFLOW_BV_WIDTH - 1)
    return bool(constraints) and all(
        isinstance(c.variable, str) and bool(c.variable)
        and c.operator in _NEGATE_OP
        and type(c.bound_value) is int and -limit <= c.bound_value < limit
        for c in constraints
    )


def _bv_signed(value: int, width: int = _OVERFLOW_BV_WIDTH) -> int:
    """Signed interpretation of an unsigned bitvector model value."""
    if value >= (1 << (width - 1)):
        return value - (1 << width)
    return value


def _size_binding_gap(
    size_idents: list[str] | None,
    constrained_vars: set[str],
) -> str | None:
    """Why an all-vars-bounded result must stay inconclusive, if at all.

    Returns ``None`` when a sufficiency proof may be minted: the sink's
    size-argument variables are known, non-empty, and every one is
    bounded by the guard constraints. Otherwise returns the reason the
    final "guard sufficient" must demote to inconclusive — bounding
    variables that never reach the sink's size argument proves nothing
    about the copied/allocated size.
    """
    if size_idents is None:
        return (
            "sink size-argument binding unknown — bounded guard "
            "variables may be unrelated to the sink size; inconclusive"
        )
    if not size_idents:
        return (
            "sink size argument carries no bindable variables — the "
            "guard model cannot rule on it; inconclusive"
        )
    missing = sorted(set(size_idents) - constrained_vars)
    if missing:
        return (
            f"sink size depends on unconstrained "
            f"{', '.join(missing)} — guard bounds do not cover the "
            f"sink size; inconclusive"
        )
    return None


def _z3_overflow_check(
    constraints: list[BoundsConstraint],
    buffer_size: int,
    size_idents: list[str] | None = None,
    size_exprs: list[str] | None = None,
    sink_api: str = "",
) -> tuple:
    """Z3: Can length still overflow given the guard constraints?

    Bitvector model with explicit signedness.  Guard atoms use SIGNED
    comparisons — without declared-type evidence a C comparison like
    ``len < 1024`` must be assumed signed, because assuming unsigned
    silently rules out the negative-value case.  The overflow question
    uses the UNSIGNED interpretation (the copy length parameter is
    ``size_t``): a signed ``len = -1`` that passes ``len < 1024``
    reaches ``memcpy`` as ``SIZE_MAX``.  The previous ``z3.Int`` model
    had no wrap at all and declared such guards sufficient.

    ``size_idents`` names the variables appearing in the sink's size
    argument.  A "guard sufficient" verdict is only minted when those
    variables are known, non-empty, and all bounded by the guard —
    previously ``if (retries < 8) memcpy(dst, src, len)`` proved
    "sufficient" by bounding ``retries``, a variable that never
    reaches the copy.  ``None`` = binding unknown: insufficiency
    (True) may still be flagged, sufficiency (False) demotes to
    inconclusive.

    ``size_exprs`` carries the raw size-argument expression text.  When
    it parses into the supported arithmetic grammar, the source-bound
    oracle (:func:`_copy_bound_source_bound`) answers instead — it
    encodes the arithmetic the sink actually computes, so
    ``memcpy(dst, src, len + hdr)`` is decided on the SUM, not on each
    variable alone.  When the expression is PRESENT but outside the
    grammar, the per-variable proof demotes to inconclusive.
    ``sink_api`` lets the model refuse sufficiency proofs for
    ``strncat``, whose write size also depends on the existing
    destination content this model does not track.
    """
    if not _signed_guard_bounds_fit(constraints):
        return (None, "guard bounds do not fit the signed 64-bit model — inconclusive", None)
    if type(buffer_size) is not int or not 0 <= buffer_size < (1 << _OVERFLOW_BV_WIDTH):
        return (None, "buffer size does not fit the unsigned 64-bit model — inconclusive", None)

    api_base = (
        sink_api.rsplit(".", maxsplit=1)[-1] if "." in sink_api
        else sink_api
    )

    if size_exprs is not None and len(size_exprs) == 1:
        node = _parse_size_expr(size_exprs[0])
        if node is not None:
            return _copy_bound_source_bound(
                constraints, buffer_size, node, size_exprs[0], api_base,
            )

    import z3

    from core.smt_solver.session import check_solver, new_solver

    solver = new_solver()

    vars_map: dict[str, z3.BitVecRef] = {}
    for c in constraints:
        if c.variable not in vars_map:
            vars_map[c.variable] = z3.BitVec(c.variable, _OVERFLOW_BV_WIDTH)

    # Guard constraints — z3py's overloaded comparisons on bitvectors
    # are signed (BVSLT/BVSLE/...).
    for c in constraints:
        v = vars_map[c.variable]
        bv_val = z3.BitVecVal(c.bound_value, _OVERFLOW_BV_WIDTH)
        if c.operator == "<":
            solver.add(v < bv_val)
        elif c.operator == "<=":
            solver.add(v <= bv_val)
        elif c.operator == ">":
            solver.add(v > bv_val)
        elif c.operator == ">=":
            solver.add(v >= bv_val)
        elif c.operator == "==":
            solver.add(v == bv_val)
        elif c.operator == "!=":
            solver.add(v != bv_val)

    bv_buffer = z3.BitVecVal(buffer_size, _OVERFLOW_BV_WIDTH)

    # Ask: can any constrained variable, as the sink's size_t argument,
    # exceed buffer_size?  With a known binding, only variables that
    # actually feed the size argument can ground an insufficiency
    # claim about this sink.
    for name, v in vars_map.items():
        if size_idents is not None and name not in size_idents:
            continue
        solver.push()
        solver.add(z3.UGT(v, bv_buffer))
        result = check_solver(solver)
        if result == z3.sat:
            model = solver.model()
            witness: dict[str, int] = {}
            for wname, wv in vars_map.items():
                wval = model[wv]
                if wval is not None:
                    try:
                        witness[wname] = _bv_signed(wval.as_long())
                    except AttributeError:
                        pass
            solver.pop()
            shown = witness.get(name)
            wrap_note = (
                " (negative value wraps to a huge size_t)"
                if shown is not None and shown < 0 else ""
            )
            return (
                True,
                (
                    f"overflow possible: {name} can be {shown} with "
                    f"unsigned interpretation > {buffer_size}{wrap_note}"
                ),
                witness or None,
            )
        if result == z3.unknown:
            solver.pop()
            return (None, "solver returned unknown — guard sufficiency inconclusive", None)
        solver.pop()

    gap = _size_binding_gap(size_idents, set(vars_map))
    if gap is not None:
        return (None, gap, None)
    if api_base == "strncat":
        return (None, _STRNCAT_NO_PROOF_REASON, None)
    if size_exprs is not None:
        # The size argument's actual arithmetic is known but outside
        # the supported grammar — per-variable bounds are not a proof
        # about an expression the model never saw.
        return (
            None,
            (
                "size expression outside the supported arithmetic "
                "model — per-variable bounds do not prove the copy "
                "length safe; inconclusive"
            ),
            None,
        )
    return (
        False,
        (
            f"guard sufficient: size-argument vars "
            f"({', '.join(sorted(size_idents or []))}) all ≤ {buffer_size} "
            f"(unsigned interpretation, signed guard atoms)"
        ),
        None,
    )


def _add_signed_guard_atoms(
    solver: Any,
    constraints: list[BoundsConstraint],
    vars_map: dict[str, Any],
    z3_mod: Any,
    width: int = _OVERFLOW_BV_WIDTH,
) -> None:
    """Assert guard atoms with SIGNED comparisons on ``width``-bit vars.

    z3py's overloaded comparison operators on bitvectors are signed
    (BVSLT/BVSLE/...), matching the doctrine that C guards must be
    assumed signed absent declared-type evidence.
    """
    for c in constraints:
        v = vars_map[c.variable]
        bv_val = z3_mod.BitVecVal(c.bound_value, width)
        if c.operator == "<":
            solver.add(v < bv_val)
        elif c.operator == "<=":
            solver.add(v <= bv_val)
        elif c.operator == ">":
            solver.add(v > bv_val)
        elif c.operator == ">=":
            solver.add(v >= bv_val)
        elif c.operator == "==":
            solver.add(v == bv_val)
        elif c.operator == "!=":
            solver.add(v != bv_val)


def _guards_hold_signed(
    constraints: list[BoundsConstraint],
    var_values: dict[str, int],
) -> bool:
    """Replay guard atoms under the signed interpretation, natively."""
    import operator as op
    comparisons = {"<": op.lt, "<=": op.le, ">": op.gt,
                   ">=": op.ge, "==": op.eq, "!=": op.ne}
    for c in constraints:
        if c.variable not in var_values or c.operator not in comparisons:
            return False
        signed = _bv_signed(var_values[c.variable])
        if not comparisons[c.operator](signed, c.bound_value):
            return False
    return True


#: strncat's write size is strlen(dst) + n + 1 — the destination's
#: existing content is outside every length-vs-capacity model here, so
#: a bound on n alone never proves the write fits.
_STRNCAT_NO_PROOF_REASON = (
    "strncat appends to existing destination content the model does "
    "not track — a bound on the length argument is no sufficiency "
    "proof; inconclusive"
)


def _copy_bound_source_bound(
    constraints: list[BoundsConstraint],
    buffer_size: int,
    node: tuple,
    expr_text: str,
    api_base: str,
) -> tuple:
    """Source-bound copy-length oracle over the parsed size expression.

    Encodes the EXACT arithmetic of the sink's length argument in a
    wide bitvector domain, truncates to the 64-bit value the sink
    receives (wrap-truthful: arithmetic that wraps modulo 2**64 hands
    the sink the wrapped, smaller value), and asks whether that value
    can exceed the destination capacity.  For ``strncat`` the write is
    modelled as length + 1 (the terminator) in a 65-bit domain, and a
    no-overflow outcome never becomes a proof — the existing
    destination content is outside the model.

    Verdicts: SAT mints insufficiency (True) only after the witness
    replays independently in exact Python arithmetic; UNSAT mints the
    fits-the-buffer proof (False) only when every expression variable
    is guard-bounded and the sink is not strncat.
    """
    import z3

    from core.smt_solver.session import check_solver, new_solver

    atoms = _size_expr_atoms(node)
    width = 64 * atoms + atoms
    solver = new_solver()

    var_bvs: dict[str, Any] = {}
    for c in constraints:
        if c.variable not in var_bvs:
            var_bvs[c.variable] = z3.BitVec(c.variable, 64)
    _add_signed_guard_atoms(solver, constraints, var_bvs, z3)

    expr_vars = sorted(_size_expr_vars(node))
    for name in expr_vars:
        if name not in var_bvs:
            var_bvs[name] = z3.BitVec(name, 64)

    sizeof_texts = _size_expr_sizeofs(node)
    sizeof_bvs: dict[str, Any] = {}
    for text in sizeof_texts:
        sv = z3.BitVec(text, 64)
        sizeof_bvs[text] = sv
        solver.add(z3.UGE(sv, z3.BitVecVal(1, 64)))
        solver.add(z3.ULT(sv, z3.BitVecVal(_SIZEOF_ATOM_MAX, 64)))
    sizeof_note = (
        " (sizeof terms assumed in [1, 2**32))" if sizeof_texts else ""
    )

    wide = _size_expr_encode(node, width, var_bvs, sizeof_bvs, z3)
    arg64 = z3.Extract(63, 0, wide)
    if api_base == "strncat":
        # length + 1 for the terminator, exact in a 65-bit domain.
        effective = z3.ZeroExt(1, arg64) + z3.BitVecVal(1, 65)
        solver.add(z3.UGT(effective, z3.BitVecVal(buffer_size, 65)))
    else:
        solver.add(z3.UGT(arg64, z3.BitVecVal(buffer_size, 64)))

    result = check_solver(solver)
    if result not in (z3.sat, z3.unsat):
        return (
            None,
            "solver returned unknown — guard sufficiency inconclusive",
            None,
        )
    if result == z3.sat:
        model = solver.model()
        try:
            var_values = {
                name: model.eval(bv, model_completion=True).as_long()
                for name, bv in var_bvs.items()
            }
            sizeof_values = {
                text: model.eval(bv, model_completion=True).as_long()
                for text, bv in sizeof_bvs.items()
            }
        except AttributeError:
            return (
                None,
                "overflow witness could not be extracted — no claim",
                None,
            )
        value = _size_expr_value(node, var_values, sizeof_values)
        arg = value % (1 << 64)
        effective_len = arg + 1 if api_base == "strncat" else arg
        replay_ok = (
            effective_len > buffer_size
            and _guards_hold_signed(constraints, var_values)
            and all(1 <= v < _SIZEOF_ATOM_MAX for v in sizeof_values.values())
        )
        if not replay_ok:
            return (
                None,
                "overflow witness failed independent replay — no claim",
                None,
            )
        witness: dict[str, int] = {
            name: _bv_signed(v) for name, v in var_values.items()
        }
        witness.update(sizeof_values)
        terminator_note = (
            " including the appended terminator"
            if api_base == "strncat" else ""
        )
        wrap_note = (
            " — the source arithmetic wraps modulo 2**64"
            if value != arg else ""
        )
        return (
            True,
            (
                f"overflow possible: copy length ({expr_text}) can be "
                f"{effective_len}{terminator_note} > buffer size "
                f"{buffer_size}{wrap_note}{sizeof_note}"
            ),
            witness,
            "copy-bound/source-bound",
        )

    gap = _size_binding_gap(expr_vars, {c.variable for c in constraints})
    if gap is not None:
        return (None, gap, None)
    if api_base == "strncat":
        return (None, _STRNCAT_NO_PROOF_REASON, None)
    return (
        False,
        (
            f"guard sufficient: copy length ({expr_text}) stays ≤ "
            f"{buffer_size} under the guard bounds (unsigned "
            f"interpretation, signed guard atoms){sizeof_note}"
        ),
        None,
        "copy-bound/source-bound",
    )


def _alloc_wrap_source_bound(
    constraints: list[BoundsConstraint],
    nodes: list[tuple],
    size_exprs: list[str],
) -> tuple:
    """Source-bound allocation-wrap oracle over parsed size expression(s).

    Encodes the EXACT arithmetic of the allocation's size argument(s)
    in a wide bitvector domain (no wrap of its own) and asks whether
    the mathematical value can reach 2**64 — i.e. whether the size_t
    the allocator receives is a wrapped, too-small number.  Multiple
    expressions (calloc's two arguments) multiply, matching the
    allocator's semantics.

    Atom semantics: guard-constrained variables share the signed guard
    model's 64-bit bitvectors (read unsigned at the sink, matching the
    copy-length model); free variables range over the full 64-bit
    domain; sizeof terms are assumed in [1, 2**32).

    Verdicts: SAT mints insufficiency (True) only after the witness
    replays independently in exact Python arithmetic; UNSAT mints the
    no-wrap proof (False) only when the expression actually contains
    arithmetic (>= 2 atoms under an operator) and every expression
    variable is guard-bounded — otherwise inconclusive.
    """
    display = " * ".join(size_exprs)
    tree = nodes[0] if len(nodes) == 1 else ("mul", list(nodes))
    atoms = _size_expr_atoms(tree)
    if atoms > _SIZE_EXPR_MAX_ATOMS:
        # Per-expression parses fit the cap but the calloc product of
        # both arguments exceeds it — outside the supported model.
        return (
            None,
            "size expression outside the supported arithmetic model "
            "— sufficiency inconclusive",
            None,
        )
    if tree[0] not in ("add", "mul"):
        # A single atom has no arithmetic to wrap: a lone 64-bit value
        # never reaches 2**64.  Sufficiency against the BUFFER is a
        # different question this oracle does not answer.
        return (
            None,
            f"allocation size ({display}) is a single term — no "
            f"arithmetic to wrap; inconclusive",
            None,
        )

    import z3

    from core.smt_solver.session import check_solver, new_solver

    width = 64 * atoms + atoms
    solver = new_solver()

    var_bvs: dict[str, Any] = {}
    for c in constraints:
        if c.variable not in var_bvs:
            var_bvs[c.variable] = z3.BitVec(c.variable, 64)
    _add_signed_guard_atoms(solver, constraints, var_bvs, z3)

    expr_vars = sorted(_size_expr_vars(tree))
    for name in expr_vars:
        if name not in var_bvs:
            var_bvs[name] = z3.BitVec(name, 64)

    sizeof_texts = _size_expr_sizeofs(tree)
    sizeof_bvs: dict[str, Any] = {}
    for text in sizeof_texts:
        sv = z3.BitVec(text, 64)
        sizeof_bvs[text] = sv
        solver.add(z3.UGE(sv, z3.BitVecVal(1, 64)))
        solver.add(z3.ULT(sv, z3.BitVecVal(_SIZEOF_ATOM_MAX, 64)))
    sizeof_note = (
        " (sizeof terms assumed in [1, 2**32))" if sizeof_texts else ""
    )

    wide = _size_expr_encode(tree, width, var_bvs, sizeof_bvs, z3)
    solver.add(
        z3.Extract(width - 1, 64, wide) != z3.BitVecVal(0, width - 64),
    )

    result = check_solver(solver)
    if result not in (z3.sat, z3.unsat):
        return (
            None,
            "solver returned unknown — allocation overflow inconclusive",
            None,
        )
    if result == z3.sat:
        model = solver.model()
        try:
            var_values = {
                name: model.eval(bv, model_completion=True).as_long()
                for name, bv in var_bvs.items()
            }
            sizeof_values = {
                text: model.eval(bv, model_completion=True).as_long()
                for text, bv in sizeof_bvs.items()
            }
        except AttributeError:
            return (None, "wrap witness could not be extracted — no claim", None)
        value = _size_expr_value(tree, var_values, sizeof_values)
        replay_ok = (
            value >= (1 << 64)
            and _guards_hold_signed(constraints, var_values)
            and all(1 <= v < _SIZEOF_ATOM_MAX for v in sizeof_values.values())
        )
        if not replay_ok:
            return (
                None,
                "wrap witness failed independent replay — no claim",
                None,
            )
        witness: dict[str, int] = {
            name: _bv_signed(v) for name, v in var_values.items()
        }
        witness.update(sizeof_values)
        return (
            True,
            (
                f"allocation size ({display}) can reach {value} — at "
                f"least 2**64, so the size_t the allocator receives "
                f"wraps to a too-small value{sizeof_note}"
            ),
            witness,
            "alloc-wrap/source-bound",
        )

    gap = _size_binding_gap(expr_vars, {c.variable for c in constraints})
    if gap is not None:
        return (None, gap, None)
    return (
        False,
        (
            f"allocation arithmetic ({display}) cannot reach 2**64 "
            f"under the guard bounds — no size_t wrap{sizeof_note}"
        ),
        None,
        "alloc-wrap/source-bound",
    )


def _z3_alloc_overflow_check(
    constraints: list[BoundsConstraint],
    size_idents: list[str] | None = None,
    size_exprs: list[str] | None = None,
) -> tuple:
    """Z3: Can an allocation size integer-overflow given the constraints?

    Guard atoms are encoded with SIGNED comparisons: source guards on
    C integer variables must be assumed signed absent declared-type
    evidence.  The previous unsigned encoding turned ``n > -1`` into
    ``UGT(n, 0xFF..FF)`` — unsatisfiable — so every follow-on
    multiplication query came back UNSAT and the check declared
    "allocation size cannot overflow" from a mis-modeled guard.  The
    wrap question itself stays on the unsigned (size_t) product.

    ``size_idents`` names the variables in the allocation's size
    argument(s).  A no-overflow proof is only minted when they are
    known, non-empty, and all guard-bounded — previously a guard on
    an unrelated loop counter could "prove" ``malloc(n * size)``
    safe without any constraint touching ``n`` or ``size``.  ``None``
    = binding unknown: wrap witnesses (True) may still be flagged,
    the no-overflow proof (False) demotes to inconclusive.

    ``size_exprs`` carries the raw size-argument expression text(s).
    When every expression parses into the supported arithmetic grammar,
    the source-bound oracle (:func:`_alloc_wrap_source_bound`) answers
    instead — it encodes the actual arithmetic, so ``malloc(n * m * k)``
    and sum-of-products shapes are decided exactly rather than by the
    pairwise heuristic below.  When expressions are PRESENT but outside
    the grammar, the pairwise no-overflow proof demotes to inconclusive:
    bounding variable pairs proves nothing about arithmetic the model
    never saw.
    """
    if not _signed_guard_bounds_fit(constraints):
        return (None, "guard bounds do not fit the signed 64-bit model — inconclusive", None)

    if size_exprs is not None:
        nodes = [_parse_size_expr(text) for text in size_exprs]
        parsed_nodes = [node for node in nodes if node is not None]
        if size_exprs and len(parsed_nodes) == len(nodes):
            return _alloc_wrap_source_bound(constraints, parsed_nodes, size_exprs)

    import z3

    from core.smt_solver.session import check_solver, new_solver

    solver = new_solver()

    vars_map: dict[str, z3.BitVecRef] = {}
    for c in constraints:
        if c.variable not in vars_map:
            vars_map[c.variable] = z3.BitVec(c.variable, 64)

    # z3py's overloaded comparisons on bitvectors are signed.
    for c in constraints:
        v = vars_map[c.variable]
        bv_val = z3.BitVecVal(c.bound_value, 64)
        if c.operator == "<":
            solver.add(v < bv_val)
        elif c.operator == "<=":
            solver.add(v <= bv_val)
        elif c.operator == ">":
            solver.add(v > bv_val)
        elif c.operator == ">=":
            solver.add(v >= bv_val)
        elif c.operator == "==":
            solver.add(v == bv_val)
        elif c.operator == "!=":
            solver.add(v != bv_val)

    # Check: can multiplication of any two constrained vars wrap?
    # With a known binding, only variables that feed the allocation
    # size can ground a wrap claim about this sink.
    var_list = [
        (name, v) for name, v in vars_map.items()
        if size_idents is None or name in size_idents
    ]
    if len(var_list) >= 2:
        for i in range(len(var_list)):
            for j in range(i + 1, len(var_list)):
                (_, a), (_, b) = var_list[i], var_list[j]
                solver.push()
                a_ext = z3.ZeroExt(64, a)
                b_ext = z3.ZeroExt(64, b)
                full_product = a_ext * b_ext
                upper_bits = z3.Extract(127, 64, full_product)
                solver.add(upper_bits != z3.BitVecVal(0, 64))

                result = check_solver(solver)
                if result == z3.sat:
                    model = solver.model()
                    witness = {}
                    for wn, wv in vars_map.items():
                        wval = model[wv]
                        if wval is not None:
                            try:
                                witness[wn] = wval.as_long()
                            except AttributeError:
                                pass
                    solver.pop()
                    return (True, "integer overflow in allocation size is possible", witness or None)
                solver.pop()
                if result == z3.unknown:
                    return (None, "solver returned unknown — allocation overflow inconclusive", None)
        gap = _size_binding_gap(size_idents, set(vars_map))
        if gap is not None:
            return (None, gap, None)
        if size_exprs is not None:
            # The size argument's actual arithmetic is known but
            # outside the supported grammar (casts, shifts, calls, or
            # a sum the pairwise model never checks) — pairwise
            # variable bounds are not a proof about that expression.
            return (
                None,
                (
                    "size expression outside the supported arithmetic "
                    "model — pairwise bounds do not prove the "
                    "allocation arithmetic safe; inconclusive"
                ),
                None,
            )
        return (
            False,
            (
                f"allocation size over "
                f"({', '.join(sorted(size_idents or []))}) cannot "
                f"overflow given constraints"
            ),
            None,
        )

    # Fewer than two bindable constrained variables give the
    # multiplication model nothing to check — that is the ABSENCE of
    # an analysis, not a proof that the allocation size cannot
    # overflow.  Returning False here used to stamp
    # guard_sufficient=True vacuously.  Prefer the binding-specific
    # reason when the sink's size argument is what starves the model.
    gap = _size_binding_gap(size_idents, set(vars_map))
    if gap is not None:
        return (None, gap, None)
    return (
        None,
        (
            "insufficient variables for multiplication overflow check "
            "— inconclusive"
        ),
        None,
    )


def _z3_consistency_check(
    constraints: list[BoundsConstraint],
) -> tuple[bool | None, str, dict[str, int] | None]:
    """Z3: Are the constraints internally consistent?

    Consistency is NOT sufficiency: a satisfiable guard says nothing
    about whether the guard prevents the bug class at this sink.  This
    check therefore never produces a verdict — it exists only to keep
    the dispatch total for sink classes without a sufficiency model.
    Returning False here used to stamp guard_sufficient=True for every
    non-memcpy/non-alloc sink with any resolvable guard.
    """
    import z3

    from core.smt_solver.session import check_solver, new_solver

    solver = new_solver()

    vars_map: dict[str, z3.ArithRef] = {}
    for c in constraints:
        if c.variable not in vars_map:
            vars_map[c.variable] = z3.Int(c.variable)

    for c in constraints:
        v = vars_map[c.variable]
        if c.operator == "<":
            solver.add(v < c.bound_value)
        elif c.operator == "<=":
            solver.add(v <= c.bound_value)
        elif c.operator == ">":
            solver.add(v > c.bound_value)
        elif c.operator == ">=":
            solver.add(v >= c.bound_value)
        elif c.operator == "==":
            solver.add(v == c.bound_value)
        elif c.operator == "!=":
            solver.add(v != c.bound_value)

    result = check_solver(solver)
    if result not in (z3.sat, z3.unsat):
        return (None, "solver returned unknown — consistency inconclusive", None)
    if result == z3.unsat:
        return (
            None,
            (
                "constraints are contradictory — no sufficiency model "
                "for this sink class; inconclusive"
            ),
            None,
        )
    return (
        None,
        (
            "constraints are consistent — consistency is not a "
            "sufficiency proof; inconclusive"
        ),
        None,
    )


def _z3_dispatch_json(request: dict) -> Any:
    """Child-side dispatcher for the JSON protocol.

    Rebuilds dataclass arguments from the plain dicts the parent sent,
    routes to the in-process ``_z3_*_check`` implementations, and
    flattens their results back to JSON-native shapes (lists / dicts /
    primitives) — only the verdict fields cross the process boundary.
    """
    tag = request.get("tag")
    args = request.get("args") or {}
    if tag == "invariant_site_batch":
        from .invariant_batch import run_request
        return run_request(args)
    if tag == "invariant_preservation":
        from .invariant_worker import run_request
        return run_request(args)
    if tag == "overflow_disproof":
        from .overflow_disproof import run_request
        return run_request(args)
    if tag == "literal_call":
        from .literal_call import check_literal_calls
        return check_literal_calls(**args)
    if tag == "guard_sufficiency":
        constraints = [BoundsConstraint(**c) for c in args["constraints"]]
        result = _z3_dispatch(
            constraints, args.get("buffer_size"), args.get("sink_api", ""),
            args.get("size_idents"), args.get("size_exprs"),
        )
        return list(result) if result is not None else None
    if tag == "path_feasibility":
        constraints = [BoundsConstraint(**c) for c in args["constraints"]]
        return list(_z3_path_feasibility_check(constraints))
    if tag == "signed_mismatch":
        return asdict(_z3_signed_mismatch_check(
            args["variable"], args["operator"],
            args["bound"], args["bit_width"],
            [BoundsConstraint(**c) for c in args["constraints"]] if args.get("constraints") is not None else None,
        ))
    if tag == "auth_bypass":
        return asdict(_z3_auth_bypass_check(
            args["guard_text"], list(args.get("bypassed_checks") or []),
        ))
    if tag == "lock_discipline":
        return asdict(_z3_lock_discipline_check(
            args["guard_text"], args["lock_func"], args["ret_line"],
        ))
    if tag == "resource_leak":
        return asdict(_z3_resource_leak_check(
            args["guard_text"], args["var_name"], args["alloc_func"],
            args["alloc_line"], args["ret_line"],
        ))
    if tag == "integer_narrowing":
        return asdict(_z3_integer_narrowing_check(
            args["var_name"], args["src_type"],
            args["dest_type"], args["assign_line"],
        ))
    return None


def _z3_path_feasibility_check(
    constraints: list[BoundsConstraint],
) -> tuple[bool | None, str, dict[str, int] | None]:
    """Z3: Check if all constraints can be satisfied simultaneously.

    Uses z3.Int (integer sort) rather than bitvectors because guards
    extracted from tree-sitter are arithmetic comparisons, not
    bit-width-bounded.  Uses core.smt_solver.session for solver
    construction with timeout.
    """
    from core.smt_solver.availability import z3
    from core.smt_solver.session import check_solver, new_solver

    solver = new_solver()

    vars_map: dict[str, z3.ArithRef] = {}
    for c in constraints:
        if c.variable not in vars_map:
            vars_map[c.variable] = z3.Int(c.variable)

    for c in constraints:
        v = vars_map[c.variable]
        if c.operator == "<":
            solver.add(v < c.bound_value)
        elif c.operator == "<=":
            solver.add(v <= c.bound_value)
        elif c.operator == ">":
            solver.add(v > c.bound_value)
        elif c.operator == ">=":
            solver.add(v >= c.bound_value)
        elif c.operator == "==":
            solver.add(v == c.bound_value)
        elif c.operator == "!=":
            solver.add(v != c.bound_value)

    result = check_solver(solver)
    if result == z3.unsat:
        return (False, "path infeasible: guard conjunction is unsatisfiable", None)
    if result == z3.sat:
        model = solver.model()
        witness = {}
        for name, var in vars_map.items():
            val = model[var]
            if val is not None:
                try:
                    witness[name] = val.as_long()
                except AttributeError:
                    pass
        return (True, "path feasible", witness or None)
    return (None, "solver returned unknown — path feasibility inconclusive", None)


def _z3_signed_mismatch_check(
    variable: str,
    operator: str,
    bound: int,
    bit_width: int,
    constraints: list[BoundsConstraint] | None = None,
) -> SignedMismatchResult:
    """Solve the supplied signed-comparison model, never infer C conversions."""
    from core.smt_solver.availability import z3
    from core.smt_solver.session import check_solver, new_solver
    from core.smt_solver.witness import format_vars

    if (type(bit_width) is not int or not 1 <= bit_width <= 64
            or operator not in {"<", "<="} or not isinstance(variable, str)
            or not variable or type(bound) is not int or not 0 <= bound < (1 << (bit_width - 1))):
        return SignedMismatchResult(reasoning="unsupported comparison model — inconclusive")
    constraints = [BoundsConstraint(variable, operator, bound)] if constraints is None else list(constraints)
    limit = 1 << (bit_width - 1)
    if any(not isinstance(c.variable, str) or not c.variable or c.operator not in _NEGATE_OP
           or type(c.bound_value) is not int or not -limit <= c.bound_value < limit for c in constraints):
        return SignedMismatchResult(reasoning="unsupported guard model — inconclusive")
    solver = new_solver()
    variables = {name: z3.BitVec(name, bit_width) for name in {variable} | {c.variable for c in constraints}}
    for c in constraints:
        value, constant = variables[c.variable], z3.BitVecVal(c.bound_value, bit_width)
        expressions = {"<": value < constant, "<=": value <= constant, ">": value > constant,
                       ">=": value >= constant, "==": value == constant, "!=": value != constant}
        solver.add(expressions[c.operator])
    value = variables[variable]
    # Assert the named comparison too: explicit constraints may omit it.
    solver.add(value < bound if operator == "<" else value <= bound)
    solver.add(value < 0, z3.UGT(value, z3.BitVecVal(bound, bit_width)))
    result = check_solver(solver)
    if result == z3.unknown:
        return SignedMismatchResult(reasoning="solver returned unknown — comparison model inconclusive")
    if result == z3.unsat:
        return SignedMismatchResult(reasoning="supplied comparison model has no mismatch (Z3 UNSAT)")
    try:
        witness = format_vars(solver.model(), variables, signed=True, completion=True)
    except Exception:
        return SignedMismatchResult(reasoning="comparison model unavailable — no witness claim")
    if not _mismatch_witness_valid(witness, variable, bound, bit_width, constraints):
        return SignedMismatchResult(reasoning="comparison witness failed replay — no mismatch claim")
    return SignedMismatchResult(
        mismatch=True, variable=variable, witness=witness,
        reasoning="explicit signed-comparison model admits a negative value with a larger unsigned interpretation",
    )


def _z3_auth_bypass_check(
    guard_text: str,
    bypassed_checks: list[str],
) -> AuthBypassResult:
    """Z3: Check if an early-return guard condition is satisfiable.

    If SAT, the early return can be taken, bypassing the later auth
    checks.  The guard condition is parsed for comparisons and encoded
    as Z3 integer constraints.  A satisfying assignment is the witness
    that demonstrates the bypass.
    """
    from core.smt_solver.availability import z3
    from core.smt_solver.session import check_solver, new_solver

    constraints = _constraints_from_guard_text(guard_text)

    if constraints is None:
        # Boolean structure (||/!/ternary) the conjunctive model cannot
        # represent — a conjunction of the atoms would be a mis-model
        # and its UNSAT a false "no bypass possible".  Conservatively
        # treat the guard as satisfiable (same direction as the
        # non-numeric case): the bypass is flagged for LLM review.
        return AuthBypassResult(
            bypass_found=True,
            guard_text=guard_text,
            bypassed_checks=bypassed_checks,
            reasoning=(
                f"early return guarded by '{guard_text.strip()}' bypasses "
                f"auth checks {', '.join(bypassed_checks)} — guard boolean "
                f"structure (||/!/ternary) not modeled, conservatively "
                f"treated as feasible"
            ),
        )
    if not constraints:
        return AuthBypassResult(
            bypass_found=True,
            guard_text=guard_text,
            bypassed_checks=bypassed_checks,
            reasoning=(
                f"early return guarded by '{guard_text.strip()}' bypasses "
                f"auth checks {', '.join(bypassed_checks)} — guard has no "
                f"numeric constraints (identity/state check, always feasible)"
            ),
        )

    solver = new_solver()
    vars_map: dict[str, z3.ArithRef] = {}
    for c in constraints:
        if c.variable not in vars_map:
            vars_map[c.variable] = z3.Int(c.variable)

    for c in constraints:
        v = vars_map[c.variable]
        if c.operator == "<":
            solver.add(v < c.bound_value)
        elif c.operator == "<=":
            solver.add(v <= c.bound_value)
        elif c.operator == ">":
            solver.add(v > c.bound_value)
        elif c.operator == ">=":
            solver.add(v >= c.bound_value)
        elif c.operator == "==":
            solver.add(v == c.bound_value)
        elif c.operator == "!=":
            solver.add(v != c.bound_value)

    result = check_solver(solver)
    if result == z3.sat:
        model = solver.model()
        witness: dict[str, Any] = {}
        for name, var in vars_map.items():
            val = model[var]
            if val is not None:
                try:
                    witness[name] = val.as_long()
                except AttributeError:
                    pass
        return AuthBypassResult(
            bypass_found=True,
            guard_text=guard_text,
            bypassed_checks=bypassed_checks,
            reasoning=(
                f"Z3 SAT: guard '{guard_text.strip()}' is satisfiable — "
                f"early return bypasses {', '.join(bypassed_checks)}"
            ),
            witness=witness or None,
        )
    if result == z3.unsat:
        return AuthBypassResult(
            bypass_found=False,
            guard_text=guard_text,
            reasoning=(
                f"Z3 UNSAT: guard '{guard_text.strip()}' is infeasible — "
                f"no bypass possible"
            ),
        )
    return AuthBypassResult(
        bypass_found=True,
        guard_text=guard_text,
        bypassed_checks=bypassed_checks,
        reasoning="Z3 timeout — conservatively flag as potential bypass",
    )


def _arithmetic_check(
    constraints: list[BoundsConstraint],
    guard: GuardCondition,
    buffer_size: int | None,
    sink_api: str,
    size_idents: list[str] | None = None,
    size_exprs: list[str] | None = None,
) -> SmtSufficiencyResult:
    """Exact fallback for the native copy check's signed-64 guard model.

    Each constrained variable is considered independently as an unsigned
    copy length, just as in _z3_overflow_check. This establishes neither
    source argument identity nor C type/conversion semantics. Allocation
    and unknown sink models remain inconclusive without Z3.

    ``size_idents`` follows the same binding policy as
    ``_z3_overflow_check``: a "sufficient" verdict requires the sink's
    size-argument variables to be known, non-empty, and all bounded;
    insufficiency may still be flagged with an unknown binding, but
    only on variables that feed the size argument when it is known.

    ``size_exprs`` tightens the proof direction further: when the size
    expression is known, the per-variable "sufficient" verdict is only
    honest if that expression IS a bare variable — any arithmetic
    (sums, products, casts) is outside this per-variable model and
    demotes the proof to inconclusive.  ``strncat`` never gets a proof:
    its write also depends on the existing destination content.
    """
    def result(feasible, reasoning, witness=None):
        return SmtSufficiencyResult(
            guard_text=guard.text, feasible=feasible, reasoning=reasoning,
            concrete_values=guard.concrete_values, witness=witness,
        )

    if buffer_size is None:
        return result(None, "no buffer size known for arithmetic check")
    if sink_api.rsplit(".", 1)[-1] not in _BUFFER_COPY_SINKS:
        return result(None, "no arithmetic sufficiency model for this sink")
    if not _signed_guard_bounds_fit(constraints):
        return result(None, "guard bounds do not fit the signed 64-bit model — inconclusive")
    if type(buffer_size) is not int or not 0 <= buffer_size < (1 << _OVERFLOW_BV_WIDTH):
        return result(None, "buffer size does not fit the unsigned 64-bit model — inconclusive")

    modulus = 1 << _OVERFLOW_BV_WIDTH
    variables = sorted({c.variable for c in constraints})
    domains = [
        BoundsConstraint(var, op, value)
        for var in variables
        for op, value in ((">=", -(modulus // 2)), ("<", modulus // 2))
    ]
    base = list(constraints) + domains
    for var in variables:
        if size_idents is not None and var not in size_idents:
            continue
        # Negative signed values become value + 2**64 at the sink.
        # Positive values retain their integer value. Query both ranges,
        # always retaining every guard constraint on every variable.
        for lower, upper in ((buffer_size - modulus, 0), (buffer_size, modulus // 2)):
            candidate = _arithmetic_path_feasibility(
                base + [BoundsConstraint(var, ">", lower), BoundsConstraint(var, "<", upper)],
                1,
            )
            if candidate.feasible is True:
                return result(True, f"unsigned copy-length model exceeds {buffer_size}", candidate.witness)
            if candidate.feasible is None:
                return result(None, "arithmetic copy-length model inconclusive")
    gap = _size_binding_gap(size_idents, set(variables))
    if gap is not None:
        return result(None, gap)
    if sink_api.rsplit(".", 1)[-1] == "strncat":
        return result(None, _STRNCAT_NO_PROOF_REASON)
    if size_exprs is not None and (
        len(size_exprs) != 1
        or (_parse_size_expr(size_exprs[0]) or ("",))[0] != "var"
    ):
        return result(None, (
            "size expression outside the supported arithmetic model — "
            "per-variable bounds do not prove the copy length safe; "
            "inconclusive"
        ))
    return result(False, f"all size-argument copy-length values fit {buffer_size} in the signed-64 guard model")


# ---------------------------------------------------------------------------
# Batch API
# ---------------------------------------------------------------------------


def check_all_sufficiency(
    guards: list[SinkGuard],
    *,
    buffer_sizes: dict[int, int] | None = None,
    size_signedness: dict[int, str] | None = None,
) -> list[list[SmtSufficiencyResult]]:
    """Check sufficiency for all guards.

    Args:
        guards: List of SinkGuard instances.
        buffer_sizes: Map of sink_line → known buffer size.
        size_signedness: Map of sink_line → proven declared signedness
            ("signed"/"unsigned") of the sink's size argument.

    Returns:
        List of results per guard (one inner list per SinkGuard).
    """
    from .safety_contract import assert_boost_only
    assert_boost_only("condition_smt")

    if buffer_sizes is None:
        buffer_sizes = {}
    if size_signedness is None:
        size_signedness = {}

    return [
        _check_guard_sufficiency(
            sg,
            buffer_size=buffer_sizes.get(sg.sink_line),
            size_signedness=size_signedness.get(sg.sink_line),
        )
        for sg in guards
    ]


# ---------------------------------------------------------------------------
# Auth bypass detection
# ---------------------------------------------------------------------------

# SEED SET — shape patterns (LSM prefix family, cred field access) plus
# two canonical exemplars. The kernel predicate bulk (ns_capable,
# inode_permission, ptrace_may_access, ...) lives in the linux_kernel
# vocab pack; project predicates arrive via
# DomainVocabulary.auth_predicates. Do not grow this list — teach the
# study loop / pack instead.
_AUTH_CHECK_PATTERNS = [
    (re.compile(r"\b(capable)\s*\("), "capability"),
    (re.compile(r"\b(security_\w+)\s*\("), "lsm"),
    (re.compile(r"\b(uid_eq)\s*\("), "uid"),
    (re.compile(r"\bcred->(uid|euid|suid|fsuid)\b"), "uid"),
]


def _auth_patterns(
    vocab: DomainVocabulary = _EMPTY_VOCAB,
) -> list[tuple[re.Pattern, str]]:
    """Seed auth patterns extended with vocab-supplied predicates."""
    patterns = list(_AUTH_CHECK_PATTERNS)
    if vocab.auth_predicates:
        by_kind: dict[str, list[str]] = {}
        for name, kind in sorted(vocab.auth_predicates):
            by_kind.setdefault(kind, []).append(name)
        for kind in sorted(by_kind):
            alts = "|".join(
                re.escape(n)
                for n in sorted(by_kind[kind], key=len, reverse=True)
            )
            patterns.append((re.compile(rf"\b({alts})\s*\("), kind))
    return patterns

# Horizontal-only indent in the three return-line patterns — the
# MULTILINE ^\s* idiom is quadratic on blank-line runs in scanned
# source (identical match set per line for the per-line users).
# The statement tail folds its trailing whitespace INTO the optional
# group (``(?:;\s*)?$``, equivalent match set): the naive
# ``\s*;?\s*$`` puts two unbounded whitespace spans around the
# optional semicolon, and a return value followed by a long
# whitespace run with no line end makes the engine try every split
# of the run between them — quadratic on a single return token.
_SUCCESS_RETURN_RE = re.compile(
    r"^[^\S\n]*return\s+(0|nil|None|True|true|EXIT_SUCCESS)\s*(?:;\s*)?$",
    re.MULTILINE,
)

_DENY_RETURN_RE = re.compile(
    r"return\s+(-E[A-Z]+|-1|EPERM|EACCES|false|False)",
)


@dataclass
class AuthBypassResult:
    """Result of checking for auth check bypass via early return."""

    #: False when the detector's prerequisites were absent (no auth
    #: checks / lock acquires / allocations / ... in the source) — the
    #: model did not APPLY, which is not a refutation.  Consumers must
    #: map inapplicable negatives to inconclusive, never to refuted.
    applicable: bool = True
    bypass_found: bool = False
    early_return_line: int = 0
    guard_text: str = ""
    bypassed_checks: list[str] = field(default_factory=list)
    reasoning: str = ""
    witness: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "bypass_found": self.bypass_found,
            "reasoning": self.reasoning,
        }
        if not self.applicable:
            d["applicable"] = False
        if int.__bool__(self.early_return_line):
            d["early_return_line"] = self.early_return_line
        if str.__len__(self.guard_text):
            d["guard_text"] = self.guard_text
        if list.__len__(self.bypassed_checks):
            d["bypassed_checks"] = list.copy(self.bypassed_checks)
        if self.witness is not None and dict.__len__(self.witness):
            d["witness"] = dict(dict.items(self.witness))
        return d


def check_auth_bypass(
    source: str,
    vocab: DomainVocabulary = _EMPTY_VOCAB,
) -> AuthBypassResult:
    """Detect auth check bypass via early success return.

    Scans for the pattern: a success return (return 0) guarded by a
    weaker condition that appears BEFORE a stronger auth check
    (capable(), uid_eq(), security_*()).  If the early return can be
    taken without passing the later auth check, the later check is
    bypassed.

    Uses Z3 when available to verify guard feasibility; falls back to
    structural ordering analysis.
    """
    from .safety_contract import assert_boost_only
    assert_boost_only("condition_smt")

    lines = source.split("\n")  # line-model: callers deliver \n-model text (universal-newline reads / split_lines span joins)

    auth_checks = _extract_auth_checks(lines, vocab)
    if not auth_checks:
        return AuthBypassResult(
            applicable=False,
            reasoning="no auth checks found in source",
        )

    success_returns = _extract_success_returns(lines)
    if not success_returns:
        return AuthBypassResult(
            applicable=False,
            reasoning="no success returns found",
        )

    last_auth_line = max(c[0] for c in auth_checks)

    for ret_line in success_returns:
        if ret_line >= last_auth_line:
            continue

        guard_text = _find_enclosing_guard(lines, ret_line)
        if not guard_text:
            continue

        if _guard_is_auth_check(guard_text, auth_checks):
            continue

        bypassed = [
            f"{atype}:{afunc}" for aline, atype, afunc in auth_checks
            if aline > ret_line
        ]
        if not bypassed:
            continue

        # Cascading permission function: if the exact same auth call
        # (same function AND arguments) appears both before and after
        # the early return, this is an intentional early-out path.
        bypassed_calls = {
            call for aline, _, call in auth_checks if aline > ret_line
        }
        earlier_calls = {
            call for aline, _, call in auth_checks if aline < ret_line
        }
        if bypassed_calls & earlier_calls:
            continue

        z3_result = _try_z3_auth_bypass(guard_text, bypassed)
        if z3_result is not None:
            if z3_result.bypass_found is False:
                # This query refutes one candidate, not every later site.
                continue
            return z3_result

        return AuthBypassResult(
            bypass_found=True,
            early_return_line=ret_line + 1,
            guard_text=guard_text,
            bypassed_checks=bypassed,
            reasoning=(
                f"success return at line {ret_line + 1} guarded by "
                f"'{guard_text.strip()}' bypasses later auth checks: "
                f"{', '.join(bypassed)}"
            ),
        )

    return AuthBypassResult(reasoning="no bypass pattern detected")


def _extract_auth_checks(
    lines: list[str],
    vocab: DomainVocabulary = _EMPTY_VOCAB,
) -> list[tuple[int, str, str]]:
    """Extract (line_idx, check_type, call_text) for auth checks.

    call_text includes function name and arguments so that e.g.
    capable(CAP_SYS_ADMIN) and capable(CAP_NET_ADMIN) are distinct.
    """
    patterns = _auth_patterns(vocab)
    results: list[tuple[int, str, str]] = []
    for i, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith(("//", "/*")):
            continue
        for pattern, check_type in patterns:
            m = pattern.search(line)
            if m:
                call_text = _extract_call_text(line, m.start())
                results.append((i, check_type, call_text))
                break
    return results


def _extract_call_text(line: str, start: int) -> str:
    """Extract 'func(args)' starting at start position."""
    depth = 0
    for i in range(start, len(line)):
        if line[i] == "(":
            depth += 1
        elif line[i] == ")":
            depth -= 1
            if depth == 0:
                return line[start:i + 1].strip()
    return line[start:].strip()


def _extract_success_returns(lines: list[str]) -> list[int]:
    """Extract line indices of success returns."""
    results: list[int] = []
    for i, line in enumerate(lines):
        if _SUCCESS_RETURN_RE.match(line):
            results.append(i)
    return results


def _extract_if_condition(stripped: str) -> str:
    """The parenthesised condition of an ``if (...)`` line."""
    paren_start = stripped.index("(")
    paren_depth = 0
    cond = []
    for ch in stripped[paren_start:]:
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth -= 1
        cond.append(ch)
        if paren_depth == 0:
            break
    return "".join(cond)


def _only_blank_or_comment_between(
    lines: list[str], start: int, end: int,
) -> bool:
    """True when every line strictly between start and end is blank or
    a comment."""
    for j in range(start + 1, end):
        s = lines[j].strip()
        if s and not s.startswith(("//", "/*", "*")):
            return False
    return True


def _find_enclosing_guard(lines: list[str], ret_line: int) -> str:
    """Walk backwards from ret_line to find the enclosing if-condition.

    Brace depth decides enclosure: an ``if`` encloses the return only
    when its opening brace is still unmatched at the return (depth goes
    negative), or when it is braceless and the return is the very next
    statement.  The previous version computed the depth and ignored it,
    so a return AFTER a closed ``if (..) { .. }`` block inherited that
    block's condition as its guard — the downstream Z3 feasibility
    calls then reasoned about a condition that does not gate the
    return at all.

    An ``else`` boundary at depth 0 aborts the walk: the return lives
    in the else branch, where the if-condition holds with INVERTED
    polarity — returning it as-is would flip the feasibility question.
    """
    depth = 0
    for i in range(ret_line - 1, max(ret_line - 15, -1), -1):
        stripped = lines[i].strip()
        opens = stripped.count("{")
        closes = stripped.count("}")
        new_depth = depth + closes - opens

        if depth == 0 and _SMT_ELSE_WORD_RE.search(stripped):
            return ""

        if stripped.startswith("if") and "(" in stripped:
            if opens:
                if new_depth < 0:
                    return _extract_if_condition(stripped)
                # Balanced: the if-block closed above the return.
            elif depth == 0 and _only_blank_or_comment_between(
                lines, i, ret_line,
            ):
                # Braceless if directly guarding the return.
                return _extract_if_condition(stripped)
        elif new_depth < 0:
            # Unmatched opener that is not an if (while/for/switch/
            # function).  Continue at the next enclosing level.
            new_depth = 0

        depth = max(new_depth, 0)
    return ""


def _guard_is_auth_check(
    guard_text: str, auth_checks: list[tuple[int, str, str]],
) -> bool:
    """Check if the guard itself is one of the auth checks."""
    return any(func_name in guard_text for _, _, func_name in auth_checks)


def _try_z3_auth_bypass(
    guard_text: str,
    bypassed_checks: list[str],
) -> AuthBypassResult | None:
    """Z3 feasibility check on the bypass guard. Returns None if Z3 unavailable."""
    if not _z3_importable():
        return None
    out = _run_z3_child("auth_bypass", {
        "guard_text": guard_text,
        "bypassed_checks": list(bypassed_checks),
    })
    return _result_from_child(AuthBypassResult, out)


# ---------------------------------------------------------------------------
# Lock discipline verification
# ---------------------------------------------------------------------------

# SEED SET — the three canonical kernel exemplars (kept because they
# double as documentation of the pattern shape). The kernel lock-pair
# bulk (down_read/up_read, lock_sock/release_sock, local_irq_*,
# preempt_*, ...) lives in the linux_kernel vocab pack; project pairs
# arrive via DomainVocabulary.lock_pairs (exact pairing) or the
# lock_acquires/lock_releases name sets (heuristic pairing). The
# suffix-based *_lock/*_unlock discovery below covers conventional
# names mechanically. Do not grow this list — teach the study loop /
# pack instead.
_LOCK_PAIRS = [
    (re.compile(r"\b(spin_lock(?:_irq(?:save)?|_bh)?)\s*\("), "spin_unlock"),
    # raw_spinlock_t: `\b` never fires inside raw_spin_unlock (the
    # underscore is a word char), so this needs its own pair — without
    # it every raw_spin_lock_irqsave scope is invisible and fully
    # locked kernel code reads as unprotected.
    (
        re.compile(r"\b(raw_spin_lock(?:_irq(?:save)?|_bh)?)\s*\("),
        "raw_spin_unlock",
    ),
    (re.compile(r"\b(mutex_lock(?:_interruptible|_killable)?)\s*\("), "mutex_unlock"),
    # rwlock_t: same word-boundary blindness as raw_spinlock — without
    # these pairs a write_lock_irq(&tasklist_lock) scope is invisible
    # and fully serialized kernel code reads as unprotected.
    (
        re.compile(r"\b(write_lock(?:_irq(?:save)?|_bh)?)\s*\("),
        "write_unlock",
    ),
    (
        re.compile(r"\b(read_lock(?:_irq(?:save)?|_bh)?)\s*\("),
        "read_unlock",
    ),
    (re.compile(r"\b(rcu_read_lock)\s*\("), "rcu_read_unlock"),
]

_RETURN_RE = re.compile(r"^[^\S\n]*return\b", re.MULTILINE)

_GOTO_RE = re.compile(r"\bgoto\s+(\w+)\s*;")

_LABEL_RE = re.compile(r"^(\w+)\s*:", re.MULTILINE)


@dataclass
class LockDisciplineResult:
    """Lexical lock-discipline observation, not a source-level proof."""

    #: False when the detector's prerequisites were absent (no auth
    #: checks / lock acquires / allocations / ... in the source) — the
    #: model did not APPLY, which is not a refutation.  Consumers must
    #: map inapplicable negatives to inconclusive, never to refuted.
    applicable: bool = True
    violation_found: bool = False
    lock_type: str = ""
    acquire_line: int = 0
    return_line: int = 0
    reasoning: str = ""
    witness: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "violation_found": self.violation_found,
            "reasoning": self.reasoning,
        }
        if not self.applicable:
            d["applicable"] = False
        if str.__len__(self.lock_type):
            d["lock_type"] = self.lock_type
        if int.__bool__(self.acquire_line):
            d["acquire_line"] = self.acquire_line
        if int.__bool__(self.return_line):
            d["return_line"] = self.return_line
        if self.witness is not None and dict.__len__(self.witness):
            d["witness"] = dict(dict.items(self.witness))
        return d


def check_lock_discipline(
    source: str,
    vocab: DomainVocabulary = _EMPTY_VOCAB,
) -> LockDisciplineResult:
    """Detect lock acquire without matching release on a return path.

    Scans for lock/unlock pairs and checks whether any return
    statement falls between an acquire and its matching release.
    Handles goto-based error paths by resolving labels. This is a lexical
    lead: neither line order nor a satisfiable nearest guard establishes
    lock ownership or complete control-flow coverage. Negative observations
    likewise cannot refute a source-level defect claim.
    """
    from .safety_contract import assert_boost_only
    assert_boost_only("condition_smt")

    lines = source.split("\n")  # line-model: callers deliver \n-model text (universal-newline reads / split_lines span joins)
    acquires = _extract_lock_acquires(lines, vocab)
    if not acquires:
        return LockDisciplineResult(
            applicable=False,
            reasoning="no lock acquires found",
        )

    returns = _extract_returns(lines)
    goto_targets = _extract_goto_targets(lines)
    labels = _extract_labels(lines)

    for acq_line, lock_func, unlock_name, lock_obj in acquires:
        unlock_lines = _find_unlocks(lines, unlock_name, lock_obj)
        if not unlock_lines:
            return LockDisciplineResult(
                violation_found=True,
                lock_type=lock_func,
                acquire_line=acq_line + 1,
                reasoning=(
                    f"{lock_func} at line {acq_line + 1} has no matching "
                    f"{unlock_name} in function"
                ),
            )

        for ret_line in returns:
            if ret_line <= acq_line:
                continue

            acq_indent = len(lines[acq_line]) - len(lines[acq_line].lstrip())
            if any(
                ul < ret_line and ul > acq_line
                and (len(lines[ul]) - len(lines[ul].lstrip())) <= acq_indent
                for ul in unlock_lines
            ):
                continue

            # if (...) { unlock(); return; } — same-indent unlock
            ret_indent = len(lines[ret_line]) - len(lines[ret_line].lstrip())
            if any(
                ul < ret_line and ul > acq_line
                and (ret_line - ul) <= 3
                and (len(lines[ul]) - len(lines[ul].lstrip())) == ret_indent
                for ul in unlock_lines
            ):
                continue

            ret_text = lines[ret_line].strip()
            if _return_is_in_error_goto_block(
                ret_line, lines, goto_targets, labels, unlock_name,
            ):
                continue

            guard = _find_enclosing_guard(lines, ret_line)
            bypassed_unlocks = [
                f"line {ul + 1}" for ul in unlock_lines if ul > ret_line
            ]

            z3_result = _try_z3_lock_discipline(
                guard, lock_func, ret_line + 1, bypassed_unlocks,
            )
            if z3_result is not None:
                if z3_result.violation_found is False:
                    # This query refutes one candidate, not every later site.
                    continue
                return z3_result

            return LockDisciplineResult(
                violation_found=True,
                lock_type=lock_func,
                acquire_line=acq_line + 1,
                return_line=ret_line + 1,
                reasoning=(
                    f"return at line {ret_line + 1} ('{ret_text}') is "
                    f"between {lock_func} (line {acq_line + 1}) and "
                    f"{unlock_name} ({', '.join(bypassed_unlocks)}) — "
                    f"lock held on exit"
                ),
            )

    return LockDisciplineResult(reasoning="all lock/unlock pairs balanced on return paths")


def _extract_lock_object(line: str, match_end: int) -> str:
    """Extract the first argument to a lock/unlock call as a normalised key.

    Returns the text between the opening '(' and the first ',' or ')',
    stripped of '&' and whitespace.  When the argument cannot be parsed
    (macros, nested calls), returns "" so callers fall back to
    name-only matching.
    """
    rest = line[match_end:]
    depth = 0
    buf: list[str] = []
    for ch in rest:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            if depth == 0:
                break
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            break
        else:
            buf.append(ch)
    def unwrap(text: str) -> str:
        # Remove only complete outer groups, never a cast or a prefix of
        # a larger expression. Bound repeated scans of one source line.
        for _ in range(32):
            if not text.startswith("("):
                return text
            nesting = 0
            for index, char in enumerate(text):
                if char == "(":
                    nesting += 1
                elif char == ")":
                    nesting -= 1
                    if nesting == 0:
                        break
            else:
                return ""
            if index != len(text) - 1 or nesting != 0:
                return ""
            text = text[1:-1].strip()
        return ""

    raw = unwrap("".join(buf).strip())
    if raw.startswith("&"):
        raw = unwrap(raw[1:].strip())
    return raw


def _extract_lock_acquires(
    lines: list[str],
    vocab: DomainVocabulary = _EMPTY_VOCAB,
) -> list[tuple[int, str, str, str]]:
    """Extract (line_idx, lock_function, expected_unlock, lock_object).

    ``lock_object`` is the normalised first argument (e.g. ``ep->lock``).
    Empty string when the argument cannot be parsed.
    """
    pairs = list(_LOCK_PAIRS)
    used = {m.pattern for m, _ in _LOCK_PAIRS}
    # Exact pairs first (vocab packs, study-discovered paired_operations).
    for acq, rel in sorted(vocab.lock_pairs):
        pat_str = rf"\b({re.escape(acq)})\s*\("
        if pat_str in used:
            continue
        pairs.append((re.compile(pat_str), rel))
        used.add(pat_str)
    # Name-set fallback: heuristically pair acquire/release names when
    # only the flat sets are available.
    if vocab.lock_acquires and vocab.lock_releases:
        for acq in sorted(vocab.lock_acquires):
            pat_str = rf"\b({re.escape(acq)})\s*\("
            if pat_str in used:
                continue
            for rel in sorted(vocab.lock_releases):
                if _paired_name_match(acq, rel):
                    pairs.append((re.compile(pat_str), rel))
                    used.add(pat_str)
                    break
    # Suffix-based discovery: scan for *_lock() / *_unlock() pairs
    # not already covered by explicit pairs or vocab.
    known_acq = {p.pattern for p, _ in pairs}
    full_text = "\n".join(lines)
    for m_lock in _SMT_LOCK_CALL_RE.finditer(full_text):
        acq_name = m_lock.group(1)
        pat_str = rf"\b({re.escape(acq_name)})\s*\("
        if pat_str in known_acq:
            continue
        unlock_name = acq_name.replace("_lock", "_unlock", 1)
        if re.search(rf"\b{re.escape(unlock_name)}\s*\(", full_text):
            pairs.append((re.compile(pat_str), unlock_name))
            known_acq.add(pat_str)

    results: list[tuple[int, str, str, str]] = []
    for i, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith(("//", "/*")):
            continue
        for pattern, unlock_name in pairs:
            m = pattern.search(line)
            if m:
                lock_obj = _extract_lock_object(line, m.end())
                results.append((i, m.group(1), unlock_name, lock_obj))
                break
    return results


def _paired_name_match(acquire: str, release: str) -> bool:
    """Heuristic: names share a root with lock/unlock or acquire/release."""
    swaps = [
        ("lock", "unlock"), ("acquire", "release"),
        ("read_lock", "read_unlock"), ("write_lock", "write_unlock"),
        ("down_", "up_"), ("get", "put"),
    ]
    a, r = acquire.lower(), release.lower()
    for s_acq, s_rel in swaps:
        if s_acq in a and r == a.replace(s_acq, s_rel, 1):
            return True
    return a.rsplit("_", 1)[0] == r.rsplit("_", 1)[0]


def _find_unlocks(
    lines: list[str],
    unlock_name: str,
    lock_object: str = "",
) -> list[int]:
    """Find releases, extending later calls only in bounded plain sequences."""
    pat = re.compile(
        rf"\b{re.escape(unlock_name)}(?:_irq(?:restore)?|_bh)?\s*\("
    )
    def simple_member_key(text: str) -> str:
        # Admit complete tokens before removing only their separating spaces.
        # Never join identifier interiors or split punctuators such as '- >'.
        if len(text) > 4096 or not text.isascii():
            return ""
        if re.fullmatch(
            r"[A-Za-z_][A-Za-z_0-9]*(?:[ \t\r\f\v]*(?:->|\.)[ \t\r\f\v]*[A-Za-z_][A-Za-z_0-9]*)*",
            text,
        ) is None:
            return ""
        return re.sub(r"[ \t\r\f\v]+", "", text)

    results: list[int] = []
    for i, line in enumerate(lines):
        m = pat.search(line)
        if not m:
            continue
        # Preserve the existing first-match and no-argument behavior.
        if not lock_object or _extract_lock_object(line, m.end()) == lock_object:
            results.append(i)
            continue
        # A later token alone never proves that a release executes. Admit
        # only an entire sequence of plain expected-release statements.
        if len(line) > 4096 or not line.isascii():
            continue
        key = simple_member_key(lock_object)
        if not key:
            continue
        text = line.strip()
        position = 0
        objects: list[str] = []
        admitted = True
        for _ in range(16):
            while position < len(text) and text[position] in " \t\r\f\v":
                position += 1
            if position == len(text):
                break
            call = pat.match(text, position)
            if call is None:
                admitted = False
                break
            end = call.end()
            depth = 1
            while end < len(text) and depth:
                char = text[end]
                if char == "(":
                    depth += 1
                    if depth > 32:
                        break
                elif char == ")":
                    depth -= 1
                elif not (char.isascii() and (char.isalnum() or char in "_&.-> \t\r\f\v")):
                    break
                end += 1
            if depth != 0:
                admitted = False
                break
            obj = _extract_lock_object(text[:end], call.end())
            obj = simple_member_key(obj)
            if not obj:
                admitted = False
                break
            while end < len(text) and text[end] in " \t\r\f\v":
                end += 1
            if end == len(text) or text[end] != ";":
                admitted = False
                break
            objects.append(obj)
            position = end + 1
        # Exhausted budgets and every trailing token refuse the extension.
        if admitted and not text[position:].strip() and key in objects:
            results.append(i)
    return results


def _extract_returns(lines: list[str]) -> list[int]:
    """Extract line indices of return statements."""
    return [i for i, line in enumerate(lines) if _RETURN_RE.match(line)]


def _extract_goto_targets(lines: list[str]) -> dict[int, str]:
    """Map line_idx → goto target label."""
    results: dict[int, str] = {}
    for i, line in enumerate(lines):
        m = _GOTO_RE.search(line)
        if m:
            results[i] = m.group(1)
    return results


def _extract_labels(lines: list[str]) -> dict[str, int]:
    """Map label_name → line_idx."""
    results: dict[str, int] = {}
    for i, line in enumerate(lines):
        m = _LABEL_RE.match(line)
        if m and m.group(1) not in ("default", "case"):
            results[m.group(1)] = i
    return results


def _return_is_in_error_goto_block(
    ret_line: int,
    lines: list[str],
    _goto_targets: dict[int, str],
    labels: dict[str, int],
    unlock_name: str,
) -> bool:
    """Check if the return is in a goto-target block that unlocks."""
    for label_line in labels.values():
        if label_line > ret_line:
            continue
        if ret_line - label_line > 10:
            continue
        block = "\n".join(lines[label_line:ret_line + 1])
        if unlock_name in block:
            return True
    return False


def _try_z3_lock_discipline(
    guard_text: str,
    lock_func: str,
    ret_line: int,
    _bypassed_unlocks: list[str],
) -> LockDisciplineResult | None:
    """Z3 feasibility check on the guard of a lock-held return."""
    if not guard_text:
        return None
    if not _z3_importable():
        return None
    out = _run_z3_child("lock_discipline", {
        "guard_text": guard_text,
        "lock_func": lock_func,
        "ret_line": ret_line,
    })
    return _result_from_child(LockDisciplineResult, out)


def _z3_lock_discipline_check(
    guard_text: str,
    lock_func: str,
    ret_line: int,
) -> LockDisciplineResult:
    """Z3: Check if a lock-held return guard is satisfiable."""
    from core.smt_solver.availability import z3
    from core.smt_solver.session import check_solver, new_solver

    constraints = _constraints_from_guard_text(guard_text)

    if constraints is None:
        # ||/!/ternary structure — conjoining the atoms would risk a
        # false "lock-held return path unreachable" UNSAT.  Same
        # conservative direction as the non-numeric case: flag it.
        return LockDisciplineResult(
            violation_found=True,
            lock_type=lock_func,
            return_line=ret_line,
            reasoning=(
                f"return at line {ret_line} guarded by "
                f"'{guard_text.strip()}' holds {lock_func} — guard "
                f"boolean structure (||/!/ternary) not modeled, "
                f"conservatively treated as feasible"
            ),
        )
    if not constraints:
        return LockDisciplineResult(
            violation_found=True,
            lock_type=lock_func,
            return_line=ret_line,
            reasoning=(
                f"return at line {ret_line} guarded by '{guard_text.strip()}' "
                f"holds {lock_func} — guard is non-numeric (always feasible)"
            ),
        )

    solver = new_solver()
    vars_map: dict[str, z3.ArithRef] = {}
    for c in constraints:
        if c.variable not in vars_map:
            vars_map[c.variable] = z3.Int(c.variable)

    for c in constraints:
        v = vars_map[c.variable]
        if c.operator == "<":
            solver.add(v < c.bound_value)
        elif c.operator == "<=":
            solver.add(v <= c.bound_value)
        elif c.operator == ">":
            solver.add(v > c.bound_value)
        elif c.operator == ">=":
            solver.add(v >= c.bound_value)
        elif c.operator == "==":
            solver.add(v == c.bound_value)
        elif c.operator == "!=":
            solver.add(v != c.bound_value)

    result = check_solver(solver)
    if result == z3.sat:
        model = solver.model()
        witness: dict[str, Any] = {}
        for name, var in vars_map.items():
            val = model[var]
            if val is not None:
                try:
                    witness[name] = val.as_long()
                except AttributeError:
                    pass
        return LockDisciplineResult(
            violation_found=True,
            lock_type=lock_func,
            return_line=ret_line,
            reasoning=(
                f"Z3 SAT: return at line {ret_line} with {lock_func} held — "
                f"guard '{guard_text.strip()}' is satisfiable"
            ),
            witness=witness or None,
        )
    if result == z3.unsat:
        return LockDisciplineResult(
            violation_found=False,
            reasoning=(
                f"Z3 UNSAT: guard '{guard_text.strip()}' is infeasible — "
                f"lock-held return path unreachable"
            ),
        )
    return LockDisciplineResult(
        violation_found=True,
        lock_type=lock_func,
        return_line=ret_line,
        reasoning="Z3 timeout — conservatively flag lock discipline issue",
    )


# ---------------------------------------------------------------------------
# Error path resource leak detection
# ---------------------------------------------------------------------------

# SEED SET — universal libc allocators, the two canonical kernel
# exemplars, and the subsystem shape regex. The kernel allocator bulk
# (kvmalloc, devm_kzalloc, alloc_skb, kstrdup, ...) lives in the
# linux_kernel vocab pack; project allocators arrive via
# DomainVocabulary.allocators / refcount_gets. Do not grow this list —
# teach the study loop / pack instead.
_ALLOC_PATTERNS = [
    re.compile(r"\b(\w+)\s*=\s*(malloc|calloc|realloc)\s*\("),
    re.compile(r"\b(\w+)\s*=\s*(kmalloc|kzalloc)\s*\("),
    re.compile(r"\b(\w+)\s*=\s*(\w+_alloc_\w+)\s*\("),
]

# SEED SET — universal free plus the canonical kernel exemplar; the
# kernel deallocator bulk lives in the linux_kernel vocab pack, and
# project deallocators arrive via DomainVocabulary.deallocators /
# refcount_puts (the *_free_* shape regex below stays).
_FREE_NAMES = frozenset({
    "free", "kfree",
})

# The name head is bounded: two unbounded word runs around
# ``_free_`` re-split a long hostile identifier against each other
# (quadratic); 256 chars of prefix sits far above real names.
_FREE_RE = re.compile(r"\b(\w{1,256}_free_\w+)\s*\(")

_ERROR_RETURN_RE = re.compile(
    r"^[^\S\n]*return\s+(-\w+|NULL|ERR_PTR\s*\(|err|ret|rc|status)",
    re.MULTILINE,
)


@dataclass
class ResourceLeakResult:
    """Result of checking error-path resource leak."""

    #: False when the detector's prerequisites were absent (no auth
    #: checks / lock acquires / allocations / ... in the source) — the
    #: model did not APPLY, which is not a refutation.  Consumers must
    #: map inapplicable negatives to inconclusive, never to refuted.
    applicable: bool = True
    leak_found: bool = False
    alloc_var: str = ""
    alloc_func: str = ""
    alloc_line: int = 0
    return_line: int = 0
    reasoning: str = ""
    witness: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "leak_found": self.leak_found,
            "reasoning": self.reasoning,
        }
        if not self.applicable:
            d["applicable"] = False
        if str.__len__(self.alloc_var):
            d["alloc_var"] = self.alloc_var
        if str.__len__(self.alloc_func):
            d["alloc_func"] = self.alloc_func
        if int.__bool__(self.alloc_line):
            d["alloc_line"] = self.alloc_line
        if int.__bool__(self.return_line):
            d["return_line"] = self.return_line
        if self.witness is not None and dict.__len__(self.witness):
            d["witness"] = dict(dict.items(self.witness))
        return d


def check_resource_leak(
    source: str,
    vocab: DomainVocabulary = _EMPTY_VOCAB,
) -> ResourceLeakResult:
    """Detect allocated resources not freed on error return paths."""
    from .safety_contract import assert_boost_only
    assert_boost_only("condition_smt")

    lines = source.split("\n")  # line-model: callers deliver \n-model text (universal-newline reads / split_lines span joins)
    allocs = _extract_allocs(lines, vocab)
    if not allocs:
        return ResourceLeakResult(
            applicable=False,
            reasoning="no allocations found",
        )

    error_returns = _extract_error_returns(lines)
    if not error_returns:
        return ResourceLeakResult(
            applicable=False,
            reasoning="no error returns found",
        )

    goto_targets = _extract_goto_targets(lines)
    labels = _extract_labels(lines)

    for alloc_line, var_name, alloc_func in allocs:
        for ret_line in error_returns:
            if ret_line <= alloc_line:
                continue

            free_line = _var_freed_between(
                lines, var_name, alloc_line, ret_line, vocab,
            )
            bypassed = False
            if free_line >= 0:
                if not _goto_bypasses_free(
                    lines, goto_targets, labels,
                    alloc_line, free_line, var_name, vocab,
                ):
                    continue
                bypassed = True

            if _return_gotos_to_free(
                ret_line, lines, goto_targets, labels, var_name, vocab,
            ):
                continue

            if not bypassed and _null_guarded_return(
                lines, alloc_line, ret_line, var_name,
            ):
                continue

            guard = _find_enclosing_guard(lines, ret_line)
            z3_result = _try_z3_resource_leak(
                guard, var_name, alloc_func, alloc_line + 1, ret_line + 1,
            )
            if z3_result is not None:
                if z3_result.leak_found is False:
                    # This query refutes one candidate, not every later site.
                    continue
                return z3_result

            return ResourceLeakResult(
                leak_found=True,
                alloc_var=var_name,
                alloc_func=alloc_func,
                alloc_line=alloc_line + 1,
                return_line=ret_line + 1,
                reasoning=(
                    f"'{var_name}' allocated by {alloc_func} at line "
                    f"{alloc_line + 1} not freed before error return at "
                    f"line {ret_line + 1}"
                ),
            )

    return ResourceLeakResult(
        reasoning="all allocations freed on error paths",
    )


def _extract_allocs(
    lines: list[str],
    vocab: DomainVocabulary = _EMPTY_VOCAB,
) -> list[tuple[int, str, str]]:
    """Extract (line_idx, variable_name, alloc_function) tuples."""
    patterns = list(_ALLOC_PATTERNS)
    if vocab.allocators:
        names = "|".join(re.escape(n) for n in sorted(vocab.allocators))
        patterns.append(re.compile(rf"\b(\w+)\s*=\s*({names})\s*\("))
    if vocab.refcount_gets:
        names = "|".join(re.escape(n) for n in sorted(vocab.refcount_gets))
        patterns.append(re.compile(rf"\b(\w+)\s*=\s*({names})\s*\("))

    results: list[tuple[int, str, str]] = []
    for i, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith(("//", "/*")):
            continue
        for pattern in patterns:
            m = pattern.search(line)
            if m:
                results.append((i, m.group(1), m.group(2)))
                break
    return results


def _extract_error_returns(lines: list[str]) -> list[int]:
    """Extract line indices of error return statements."""
    results: list[int] = []
    for i, line in enumerate(lines):
        if _ERROR_RETURN_RE.match(line):
            results.append(i)
    return results


def _build_free_patterns(
    var_name: str,
    vocab: DomainVocabulary = _EMPTY_VOCAB,
) -> tuple[re.Pattern, re.Pattern]:
    """Build free-detection regexes, extended with study-discovered names."""
    all_frees = _FREE_NAMES | vocab.deallocators | vocab.refcount_puts
    free_pat = re.compile(
        rf"\b({'|'.join(re.escape(f) for f in sorted(all_frees))})"
        rf"\s*\(\s*{re.escape(var_name)}\b"
    )
    # Same bounded name head as _FREE_RE above.
    subsystem_free_pat = re.compile(
        rf"\b\w{{1,256}}_free_\w+\s*\(\s*{re.escape(var_name)}\b"
    )
    return free_pat, subsystem_free_pat


def _var_freed_between(
    lines: list[str], var_name: str, start: int, end: int,
    vocab: DomainVocabulary = _EMPTY_VOCAB,
) -> int:
    """Return line index where var_name is freed, or -1 if not found."""
    free_pat, subsystem_free_pat = _build_free_patterns(var_name, vocab)
    for i in range(start + 1, min(end, len(lines))):
        if free_pat.search(lines[i]) or subsystem_free_pat.search(lines[i]):
            return i
    return -1


def _goto_bypasses_free(
    lines: list[str],
    goto_targets: dict[int, str],
    labels: dict[str, int],
    alloc_line: int,
    free_line: int,
    var_name: str,
    vocab: DomainVocabulary = _EMPTY_VOCAB,
) -> bool:
    """Detect gotos between alloc and return that jump past the free.

    Common kernel pattern: error_ci frees ci, error does not.
    ``goto error`` after a successful alloc bypasses error_ci's free.
    Only flags gotos that follow a successful-alloc guard (past the
    IS_ERR / NULL check) so the first goto-on-alloc-failure is ignored.
    """
    err_guard_end = alloc_line
    esc = re.escape(var_name)
    for i in range(alloc_line + 1, min(free_line, len(lines))):
        line = lines[i].strip()
        if re.search(rf"if\s*\(\s*!{esc}\s*\)", line) or re.search(
            rf"if\s*\(\s*(?:IS_ERR|!)\s*\(\s*{esc}\s*\)", line,
        ) or re.search(
            rf"if\s*\(\s*{esc}\s*==\s*NULL\s*\)", line,
        ):
            brace_depth = 0
            for j in range(i, min(free_line, len(lines))):
                brace_depth += lines[j].count("{") - lines[j].count("}")
                if brace_depth <= 0:
                    if j == i:
                        # Braceless if: guard covers the next statement
                        for nxt in range(j + 1, min(j + 4, len(lines))):
                            nxt_s = lines[nxt].strip()
                            if nxt_s and not nxt_s.startswith(("//", "/*")):
                                err_guard_end = nxt
                                break
                        else:
                            err_guard_end = j
                    else:
                        err_guard_end = j
                    break
            else:
                err_guard_end = i + 3
            break

    free_pat, subsystem_free_pat = _build_free_patterns(var_name, vocab)
    ownership_re = re.compile(rf"->\w+\s*=\s*{esc}\s*;")

    for goto_line in range(err_guard_end + 1, free_line):
        if goto_line not in goto_targets:
            continue
        target_label = goto_targets[goto_line]
        target_line = labels.get(target_label)
        if target_line is None or target_line <= free_line:
            continue
        block = "\n".join(lines[target_line:min(target_line + 10, len(lines))])
        if free_pat.search(block) or subsystem_free_pat.search(block):
            continue
        # Ownership transfer: var stored into a struct field before this
        # goto means cleanup happens via the enclosing struct (callbacks,
        # completion handlers, embedded references).
        if any(
            ownership_re.search(lines[k])
            for k in range(alloc_line + 1, goto_line)
        ):
            continue
        return True
    return False


def _return_gotos_to_free(
    ret_line: int,
    lines: list[str],
    goto_targets: dict[int, str],
    labels: dict[str, int],
    var_name: str,
    vocab: DomainVocabulary = _EMPTY_VOCAB,
) -> bool:
    """Check if there's a goto before the return leading to a block that frees."""
    all_frees = _FREE_NAMES | vocab.deallocators | vocab.refcount_puts
    for goto_line in range(max(0, ret_line - 3), ret_line):
        if goto_line in goto_targets:
            label = goto_targets[goto_line]
            label_line = labels.get(label)
            if label_line is not None:
                block = "\n".join(
                    lines[label_line:min(label_line + 10, len(lines))]
                )
                if var_name in block and (
                    any(f in block for f in all_frees)
                    or _FREE_RE.search(block)
                ):
                    return True
    return False


def _null_guarded_return(
    lines: list[str], alloc_line: int, ret_line: int, var_name: str,
) -> bool:
    """Check if the error return is guarded by a NULL check on the alloc var.

    Pattern: if (!ptr) return -ENOMEM; — this is BEFORE any use,
    so there's nothing to leak (the alloc failed).

    Only returns True if ret_line is INSIDE the null-check block (within
    3 lines of the check).  A return further away is after the alloc
    succeeded and may leak.
    """
    null_pats = [
        re.compile(rf"if\s*\(\s*!{re.escape(var_name)}\s*\)"),
        re.compile(rf"if\s*\(\s*{re.escape(var_name)}\s*==\s*NULL\s*\)"),
        re.compile(rf"if\s*\(\s*IS_ERR\s*\(\s*{re.escape(var_name)}\s*\)\s*\)"),
    ]
    for i in range(alloc_line + 1, min(ret_line + 1, len(lines))):
        line = lines[i]
        if any(p.search(line) for p in null_pats) and ret_line <= i + 3:
            return True
    return False


def _try_z3_resource_leak(
    guard_text: str,
    var_name: str,
    alloc_func: str,
    alloc_line: int,
    ret_line: int,
) -> ResourceLeakResult | None:
    """Z3 feasibility check on the guard of a leak-path return."""
    if not guard_text:
        return None
    if not _z3_importable():
        return None
    out = _run_z3_child("resource_leak", {
        "guard_text": guard_text,
        "var_name": var_name,
        "alloc_func": alloc_func,
        "alloc_line": alloc_line,
        "ret_line": ret_line,
    })
    return _result_from_child(ResourceLeakResult, out)


def _z3_resource_leak_check(
    guard_text: str,
    var_name: str,
    alloc_func: str,
    alloc_line: int,
    ret_line: int,
) -> ResourceLeakResult:
    """Z3: Check if a leak-path guard is satisfiable."""
    from core.smt_solver.availability import z3
    from core.smt_solver.session import check_solver, new_solver

    constraints = _constraints_from_guard_text(guard_text)

    if constraints is None:
        # ||/!/ternary structure — conjoining the atoms would risk a
        # false "leak path unreachable" UNSAT.  Same conservative
        # direction as the non-numeric case: flag it.
        return ResourceLeakResult(
            leak_found=True,
            alloc_var=var_name,
            alloc_func=alloc_func,
            alloc_line=alloc_line,
            return_line=ret_line,
            reasoning=(
                f"error return at line {ret_line} guarded by "
                f"'{guard_text.strip()}' leaks '{var_name}' — guard "
                f"boolean structure (||/!/ternary) not modeled, "
                f"conservatively treated as feasible"
            ),
        )
    if not constraints:
        return ResourceLeakResult(
            leak_found=True,
            alloc_var=var_name,
            alloc_func=alloc_func,
            alloc_line=alloc_line,
            return_line=ret_line,
            reasoning=(
                f"error return at line {ret_line} guarded by "
                f"'{guard_text.strip()}' leaks '{var_name}' — "
                f"guard is non-numeric (always feasible)"
            ),
        )

    solver = new_solver()
    vars_map: dict[str, z3.ArithRef] = {}
    for c in constraints:
        if c.variable not in vars_map:
            vars_map[c.variable] = z3.Int(c.variable)

    for c in constraints:
        v = vars_map[c.variable]
        if c.operator == "<":
            solver.add(v < c.bound_value)
        elif c.operator == "<=":
            solver.add(v <= c.bound_value)
        elif c.operator == ">":
            solver.add(v > c.bound_value)
        elif c.operator == ">=":
            solver.add(v >= c.bound_value)
        elif c.operator == "==":
            solver.add(v == c.bound_value)
        elif c.operator == "!=":
            solver.add(v != c.bound_value)

    result = check_solver(solver)
    if result == z3.sat:
        model = solver.model()
        witness: dict[str, Any] = {}
        for name, zvar in vars_map.items():
            val = model[zvar]
            if val is not None:
                try:
                    witness[name] = val.as_long()
                except AttributeError:
                    pass
        return ResourceLeakResult(
            leak_found=True,
            alloc_var=var_name,
            alloc_func=alloc_func,
            alloc_line=alloc_line,
            return_line=ret_line,
            reasoning=(
                f"Z3 SAT: error return at line {ret_line} leaks "
                f"'{var_name}' — guard '{guard_text.strip()}' "
                f"is satisfiable"
            ),
            witness=witness or None,
        )
    if result == z3.unsat:
        return ResourceLeakResult(
            leak_found=False,
            reasoning=(
                f"Z3 UNSAT: guard '{guard_text.strip()}' is infeasible — "
                f"leak path unreachable"
            ),
        )
    return ResourceLeakResult(
        leak_found=True,
        alloc_var=var_name,
        alloc_func=alloc_func,
        alloc_line=alloc_line,
        return_line=ret_line,
        reasoning="Z3 timeout — conservatively flag resource leak",
    )


# ---------------------------------------------------------------------------
# Null propagation detection
# ---------------------------------------------------------------------------

# Derived from the _NULLABLE_CALL_NAMES seed set below (kept as a
# module-level compiled default for the no-vocab fast path).

_NULL_CHECK_RE_TEMPLATE = r"(?:if\s*\(\s*!{var}\s*\)|if\s*\(\s*{var}\s*==\s*NULL\s*\)|if\s*\(\s*IS_ERR_OR_NULL\s*\(\s*{var}\s*\)\s*\)|if\s*\(\s*unlikely\s*\(\s*!{var}\s*\)\s*\))"

_DEREF_RE_TEMPLATE = r"(?:{var}\s*->|(?:\*\s*{var})\b)"


@dataclass
class NullPropagationResult:
    """Result of checking null propagation."""

    #: False when the detector's prerequisites were absent (no auth
    #: checks / lock acquires / allocations / ... in the source) — the
    #: model did not APPLY, which is not a refutation.  Consumers must
    #: map inapplicable negatives to inconclusive, never to refuted.
    applicable: bool = True
    null_deref_found: bool = False
    var_name: str = ""
    source_func: str = ""
    assign_line: int = 0
    deref_line: int = 0
    reasoning: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "null_deref_found": self.null_deref_found,
            "reasoning": self.reasoning,
        }
        if not self.applicable:
            d["applicable"] = False
        if str.__len__(self.var_name):
            d["var_name"] = self.var_name
        if str.__len__(self.source_func):
            d["source_func"] = self.source_func
        if int.__bool__(self.assign_line):
            d["assign_line"] = self.assign_line
        if int.__bool__(self.deref_line):
            d["deref_line"] = self.deref_line
        return d


def check_null_propagation(
    source: str, vocab: DomainVocabulary | None = None,
) -> NullPropagationResult:
    """Detect use of a possibly-NULL pointer without a null check."""
    from .safety_contract import assert_boost_only
    assert_boost_only("condition_smt")

    lines = source.split("\n")  # line-model: callers deliver \n-model text (universal-newline reads / split_lines span joins)
    assigns = _extract_nullable_assigns(lines, vocab=vocab)
    if not assigns:
        return NullPropagationResult(
            applicable=False,
            reasoning="no nullable assignments found",
        )

    null_guards = _NullBranchExitContext(source)
    for assign_line, var_name, source_func in assigns:
        first_deref = _find_first_deref(lines, var_name, assign_line)

        if first_deref is None:
            continue

        if null_guards.protects(var_name, assign_line, first_deref):
            continue

        return NullPropagationResult(
            null_deref_found=True,
            var_name=var_name,
            source_func=source_func,
            assign_line=assign_line + 1,
            deref_line=first_deref + 1,
            reasoning=(
                f"'{var_name}' from {source_func} (line {assign_line + 1}) "
                f"dereferenced at line {first_deref + 1} without null check"
            ),
        )

    return NullPropagationResult(
        reasoning="all nullable pointers checked before use",
    )


# SEED SET — universal libc allocators plus the two canonical kernel
# exemplars. The kernel bulk (kv*/devm_* allocators, driver-model
# getters like dev_get_drvdata / platform_get_resource) lives in the
# linux_kernel vocab pack; project names arrive via
# DomainVocabulary.allocators and .nullable_returns. Do not grow this
# list — teach the study loop / pack instead.
_NULLABLE_CALL_NAMES = frozenset({
    "malloc", "calloc", "realloc",
    "kmalloc", "kzalloc",
})


def _build_nullable_re(extra: frozenset = frozenset()) -> re.Pattern:
    names = _NULLABLE_CALL_NAMES | extra
    alts = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
    return re.compile(rf"\b(\w+)\s*=\s*({alts})\s*\(")


_NULLABLE_CALLS = _build_nullable_re()


class _NullBranchExitContext:
    """One bounded syntax index for diagnostic null-branch exit ownership.

    This is deliberately not a complete dominance, alias or lifetime model.
    Unknown syntax earns no guard credit; no global parser-result cache is used.
    """

    def __init__(self, source: str):
        self.data: bytes = b""
        self.nodes: tuple[Any, ...] = ()
        self.guards: tuple[Any, ...] = ()
        if len(source) > 65536:
            return
        try:
            self.data = source.encode("utf-8")
        except UnicodeError:
            return
        if len(self.data) > 65536:
            return
        try:
            # This shared helper supplies the bounded parser, never a raw parser.
            from .condition_extraction import _get_parser
            parser = _get_parser("c")
            root = parser.parse(self.data).root_node if parser is not None else None
        except Exception:
            return  # unavailable, budget refusal or cancellation: no credit
        if root is None or root.has_error:
            return
        stack, nodes = [root], []
        while stack:
            node = stack.pop()
            nodes.append(node)
            if len(nodes) > 4096:
                return
            stack.extend(node.named_children)
        self.nodes = tuple(nodes)
        self.guards = tuple(node for node in nodes if node.type == "if_statement")

    def _source_fragment(self, node):
        return self.data[node.start_byte:node.end_byte].decode("utf-8") if node is not None else ""

    @staticmethod
    def _returns(branch):
        if branch is None:
            return False
        if branch.type == "return_statement":
            return True
        if branch.type != "compound_statement":
            return False
        statements = [node for node in branch.named_children if node.type != "comment"]
        return (bool(statements) and statements[-1].type == "return_statement"
                and all(node.type == "expression_statement" for node in statements[:-1]))

    def protects(self, variable, assign_line, deref_line):
        if not self.nodes:
            return False
        # All three operations must be direct siblings. A null arm inside an
        # unrelated conditional cannot protect a use after that conditional.
        uses = [node for node in self.nodes
                if node.type in {"expression_statement", "return_statement"}
                and node.start_point[0] <= deref_line <= node.end_point[0]
                and node.parent is not None and node.parent.type == "compound_statement"
                and re.search(_DEREF_RE_TEMPLATE.format(var=re.escape(variable)), self._source_fragment(node))]
        if len(uses) != 1:
            return False
        use = uses[0]
        assignments = [node for node in use.parent.named_children
                       if node.type in {"declaration", "expression_statement"}
                       and node.start_point[0] <= assign_line <= node.end_point[0]
                       and re.search(rf"\b{re.escape(variable)}\s*=", self._source_fragment(node))]
        if len(assignments) != 1:
            return False
        assignment = assignments[0]
        condition_pattern = re.compile(_NULL_CHECK_RE_TEMPLATE.format(var=re.escape(variable)))
        for guard in self.guards:
            if (guard.parent != use.parent or guard.start_byte < assignment.end_byte
                    or guard.end_byte > use.start_byte
                    or guard.child_by_field_name("alternative") is not None):
                continue
            condition = guard.child_by_field_name("condition")
            # Match ONLY this if's own condition and the cited pointer.
            # Keep multiline conditions outside this diagnostic repair's scope.
            if condition is None or condition.start_point[0] != condition.end_point[0]:
                continue
            if condition_pattern.fullmatch("if " + self._source_fragment(condition)) is None:
                continue
            if not self._returns(guard.child_by_field_name("consequence")):
                continue
            # Credit only adjacent direct siblings, ignoring comments. Any
            # intervening declaration, directive or unknown statement declines
            # credit without guessing its effects from a node-kind vocabulary.
            if any(node.type != "comment"
                   for node in use.parent.named_children
                   if guard.end_byte <= node.start_byte < use.start_byte):
                continue
            return True
        return False


def _extract_nullable_assigns(
    lines: list[str],
    vocab: DomainVocabulary | None = None,
) -> list[tuple[int, str, str]]:
    """Extract (line_idx, var_name, source_function) from nullable calls."""
    extra = (
        (vocab.allocators | vocab.nullable_returns | vocab.refcount_gets)
        if vocab is not None else frozenset()
    )
    nullable_re = _NULLABLE_CALLS if not extra else _build_nullable_re(extra)
    results: list[tuple[int, str, str]] = []
    for i, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith(("//", "/*")):
            continue
        m = nullable_re.search(line)
        if m:
            results.append((i, m.group(1), m.group(2)))
    return results


def _find_first_deref(
    lines: list[str], var_name: str, after_line: int,
) -> int | None:
    """Find first dereference of var_name after after_line."""
    pat = re.compile(
        _DEREF_RE_TEMPLATE.format(var=re.escape(var_name))
    )
    for i in range(after_line + 1, len(lines)):
        stripped = lines[i].lstrip()
        if stripped.startswith(("//", "/*")):
            continue
        if pat.search(lines[i]):
            return i
    return None


# ---------------------------------------------------------------------------
# Integer narrowing/widening detection
# ---------------------------------------------------------------------------

_TYPE_WIDTHS: dict[str, int] = {
    "char": 8, "signed char": 8, "unsigned char": 8,
    "u8": 8, "s8": 8, "__u8": 8, "__s8": 8, "uint8_t": 8, "int8_t": 8,
    "short": 16, "unsigned short": 16,
    "u16": 16, "s16": 16, "__u16": 16, "__s16": 16, "uint16_t": 16, "int16_t": 16,
    "int": 32, "unsigned int": 32, "unsigned": 32,
    "u32": 32, "s32": 32, "__u32": 32, "__s32": 32, "uint32_t": 32, "int32_t": 32,
    "long": 64, "unsigned long": 64, "long long": 64, "unsigned long long": 64,
    "u64": 64, "s64": 64, "__u64": 64, "__s64": 64, "uint64_t": 64, "int64_t": 64,
    "size_t": 64, "ssize_t": 64, "off_t": 64, "loff_t": 64,
    "uintptr_t": 64, "ptrdiff_t": 64,
}

# C permits reordered builtin specifiers and an optional explicit int.
# Four tokens cover unsigned long long int without unbounded word scanning.
_NARROWING_BUILTIN_TYPE = (
    r"(?:(?:signed|unsigned|char|short|int|long)\s+){0,3}"
    r"(?:signed|unsigned|char|short|int|long)"
)
_NARROWING_ASSIGN_RE = re.compile(
    r"(?:^|\s)"
    r"(" + _NARROWING_BUILTIN_TYPE +
    r"|u8|u16|u32|u64|s8|s16|s32|s64"
    r"|__u8|__u16|__u32|__u64|__s8|__s16|__s32|__s64"
    r"|uint8_t|uint16_t|uint32_t|uint64_t"
    r"|int8_t|int16_t|int32_t|int64_t"
    r"|size_t|ssize_t|off_t|loff_t)"
    r"\s+(\w+)\s*="
)

_CAST_NARROWING_RE = re.compile(
    r"\(\s*((?:unsigned\s+)?(?:char|short|int|long(?:\s+long)?)"
    r"|u8|u16|u32|u64|s8|s16|s32|s64"
    r"|__u8|__u16|__u32|__u64|__s8|__s16|__s32|__s64"
    r"|uint8_t|uint16_t|uint32_t|uint64_t"
    r"|int8_t|int16_t|int32_t|int64_t"
    r"|size_t|ssize_t|off_t|loff_t)\s*\)"
    r"\s*(\w+)"
)

@dataclass
class IntegerNarrowingResult:
    """Result of checking integer narrowing."""

    narrowing_found: bool = False
    source_type: str = ""
    dest_type: str = ""
    source_width: int = 0
    dest_width: int = 0
    assign_line: int = 0
    reasoning: str = ""
    witness: dict[str, Any] | None = None
    # Native status is separate from a syntax-only narrowing candidate.
    solver_status: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "narrowing_found": self.narrowing_found,
            "reasoning": self.reasoning,
        }
        if str.__len__(self.source_type):
            d["source_type"] = self.source_type
        if str.__len__(self.dest_type):
            d["dest_type"] = self.dest_type
        if int.__bool__(self.source_width):
            d["source_width"] = self.source_width
        if int.__bool__(self.dest_width):
            d["dest_width"] = self.dest_width
        if int.__bool__(self.assign_line):
            d["assign_line"] = self.assign_line
        if self.witness is not None and dict.__len__(self.witness):
            d["witness"] = dict(dict.items(self.witness))
        if self.solver_status is not None:
            d["solver_status"] = self.solver_status
        return d


def _first_scalar_parameter_result(guards, variable, source_type, line, column):
    """Admit only a direct first initializer and a builtin by-value parameter.

    This deliberately excludes earlier control flow, aliases/references,
    volatile reads, missing syntax and unrelated source declarations.
    """
    from .narrowing_guards import _nodes

    target = guards._initializer_at(line, column)
    if target is None:
        return False
    declaration = target.parent
    body = declaration.parent if declaration is not None else None
    function = body.parent if body is not None else None
    if (body is None or body.type != "compound_statement" or function is None
            or function.type != "function_definition"):
        return False
    statements = [n for n in body.named_children if n.type != "comment"]
    if not statements or statements[0] != declaration:
        return False
    if [n for n in declaration.named_children if n.type == "init_declarator"] != [target]:
        return False
    destination = declaration.child_by_field_name("type")
    if destination is None or destination.type not in {"primitive_type", "sized_type_specifier"}:
        return False
    bindings = [n for n in _nodes(function) if guards._declares(n, variable)]
    if len(bindings) != 1 or bindings[0].type != "parameter_declaration":
        return False
    binding = bindings[0]
    # Attributes can alter builtin widths or scalar shape. No interpretation
    # of mode/vector/declarator extensions is admitted by these rules.
    declarator = function.child_by_field_name("declarator")
    for subtree in (declaration, binding, declarator):
        if subtree is None or any(n.type.startswith(("attribute", "ms_", "declspec"))
                                  for n in _nodes(subtree)):
            return False
    kind = binding.child_by_field_name("type")
    if (kind is None or kind.type not in {"primitive_type", "sized_type_specifier"}
            or " ".join(guards._node_source(kind).split()) != " ".join(source_type.split())):
        return False
    return not any(n.type == "type_qualifier" and guards._node_source(n) != "const"
                   for n in binding.named_children)


def _narrowing_result_override(guards, variable, source_type, source_range,
                               destination_type, destination_width, destination_range,
                               line, column, rhs):
    """Finite builtin result rules; unknown expressions retain old behavior."""
    if source_range is None or destination_range is None:
        return False, None
    name = re.escape(variable)
    literal = r"(0|[1-9][0-9]{0,4})(?:[uU](?:[lL]|ll|LL)?|(?:[lL]|ll|LL)[uU]?)?"
    selected = re.fullmatch(
        rf"{name}\s*(<=|<)\s*{literal}\s*\?\s*{name}\s*:\s*{literal}", rhs.strip(),
    )
    scaled = re.fullmatch(
        rf"\(\s*{name}\s*(!=|==|>=|<=|>|<)\s*0\s*\)\s*\*\s*(0|[1-9][0-9]{{0,4}})",
        rhs.strip(),
    )
    unsigned_arithmetic = re.fullmatch(
        rf"{name}\s*([/%])\s*{literal}", rhs.strip(),
    )
    unsigned_shift = re.fullmatch(
        rf"{name}\s*>>\s*(0|[1-9][0-9]{{0,2}})", rhs.strip(),
    )
    byte_product = re.fullmatch(
        rf"(?:{name}\s*\*\s*([1-9][0-9]{{0,4}})|([1-9][0-9]{{0,4}})\s*\*\s*{name})",
        rhs.strip(),
    )
    byte_left_shift = re.fullmatch(
        rf"{name}\s*<<\s*(0|[1-9][0-9]{{0,1}})", rhs.strip(),
    )
    byte_addition = re.fullmatch(
        rf"(?:{name}\s*\+\s*([1-9][0-9]{{0,4}})|([1-9][0-9]{{0,4}})\s*\+\s*{name})",
        rhs.strip(),
    )
    byte_subtraction = re.fullmatch(rf"{name}\s*-\s*([1-9][0-9]{{0,4}})", rhs.strip())
    byte_operator = r"(?:[|^]|\bbitor\b|\bxor\b)" if guards.language == "cpp" else r"[|^]"
    byte_bitwise = re.fullmatch(rf"{name}\s*({byte_operator})\s*([1-9][0-9]{{0,4}})", rhs.strip())
    complement_operator = r"(?:~|\bcompl\b)" if guards.language == "cpp" else "~"
    byte_complement = re.fullmatch(rf"{complement_operator}\s*{name}", rhs.strip())
    byte_negation = re.fullmatch(rf"-\s*{name}", rhs.strip())
    zero_product = re.fullmatch(
        rf"(?:{name}\s*\*\s*0|0\s*\*\s*{name})", rhs.strip(),
    )
    boolean_cast = (
        re.fullmatch(rf"\(\s*_Bool\s*\)\s*{name}", rhs.strip())
        if guards.language == "c" else (
            re.fullmatch(
                rf"(?:\(\s*bool\s*\)\s*{name}"
                rf"|bool\s*\(\s*{name}\s*\)"
                rf"|static_cast\s*<\s*bool\s*>\s*\(\s*{name}\s*\))",
                rhs.strip(),
            ) if guards.language == "cpp" else None
        )
    )
    if (selected is None and scaled is None and unsigned_arithmetic is None
            and boolean_cast is None and unsigned_shift is None and zero_product is None and byte_product is None and byte_left_shift is None and byte_addition is None and byte_subtraction is None and byte_complement is None and byte_negation is None and byte_bitwise is None
            or not _first_scalar_parameter_result(guards, variable, source_type, line, column)):
        return False, None
    low, high = destination_range
    if byte_bitwise is not None:
        from core.smt_solver.integer_types import integer_type
        from .integer_comparison_types import comparison_frame
        from .function_execution_frame import builtin_type_context_known

        operator, literal = byte_bitwise.groups()
        operator = {"bitor": "|", "xor": "^"}.get(operator, operator)
        constant = int(literal)
        source_kind = integer_type(source_type, "lp64")
        literal_kind = integer_type("int", "lp64")
        destination_kind = integer_type(destination_type, "lp64")
        target = guards._initializer_at(line, column)
        declarator = target.child_by_field_name("declarator") if target is not None else None
        if (1 <= constant <= 32767 and source_kind is not None and not source_kind.signed and source_kind.width == 8
                and source_kind.promoted_signed and source_kind.promoted_width == 32
                and source_range == (0, 255)
                and destination_kind is not None and not destination_kind.signed and destination_kind.width == 8
                and destination_width == 8
                and " ".join(token for token in destination_type.split()
                             if token not in {"const", "volatile"}) == "unsigned char"
                and destination_range == (0, 255)
                and comparison_frame(source_kind, literal_kind).width == 32
                and comparison_frame(source_kind, literal_kind).signed
                and declarator is not None and declarator.type == "identifier"
                and builtin_type_context_known(target.parent, guards.data, guards.language)
                and builtin_type_context_known(target.parent.parent.parent, guards.data, guards.language)):
            declaration = target.parent
            function = declaration.parent.parent
            if (all(child == target or child == declaration.child_by_field_name("type")
                    or child.type == "comment"
                    or (child.type == "type_qualifier"
                        and guards._node_source(child) in {"const", "volatile"})
                    for child in declaration.named_children)
                    and all(child in (function.child_by_field_name("type"),
                                      function.child_by_field_name("declarator"),
                                      function.child_by_field_name("body"))
                            or child.type == "comment" for child in function.named_children)):
                for value in range(256):
                    result = value | constant if operator == "|" else value ^ constant
                    if not 0 <= result < (1 << 31):
                        return False, None
                    if not low <= result <= high:
                        return True, IntegerNarrowingResult(
                            narrowing_found=True, source_type="int", dest_type=destination_type,
                            source_width=32, dest_width=8, assign_line=line + 1,
                            witness={variable: value},
                            reasoning=(f"finite LP64 expression model: {variable}={value} "
                                       f"has int bitwise result {result} for {operator} {constant}, outside "
                                       f"{destination_type} range; not a solver SAT or source proof"),
                        )
                return True, None
        return False, None
    if byte_complement is not None or byte_negation is not None:
        from core.smt_solver.integer_types import integer_type
        from .function_execution_frame import builtin_type_context_known

        source_kind = integer_type(source_type, "lp64")
        destination_kind = integer_type(destination_type, "lp64")
        target = guards._initializer_at(line, column)
        declarator = target.child_by_field_name("declarator") if target is not None else None
        if (source_kind is not None and source_kind.width == 8
                and (not source_kind.signed or byte_negation is not None)
                and source_kind.promoted_signed and source_kind.promoted_width == 32
                and source_range == ((-128, 127) if source_kind.signed else (0, 255))
                and (byte_negation is None or (source_type == destination_type
                                              and source_type in {"signed char", "unsigned char"})
                     or (source_type in {"signed char", "unsigned char"}
                         and destination_type in {"unsigned short", "unsigned short int"}))
                and destination_kind is not None
                and ((destination_kind.width == 8 and destination_width == 8
                      and " ".join(token for token in destination_type.split()
                                   if token not in {"const", "volatile"}) in {"signed char", "unsigned char"}
                      and destination_range == ((-128, 127) if destination_kind.signed else (0, 255)))
                     or ((byte_complement is not None
                          or byte_negation is not None)
                         and destination_kind.width == 16
                         and not destination_kind.signed and destination_width == 16
                         and " ".join(token for token in destination_type.split()
                                      if token not in {"const", "volatile"}) in {"unsigned short", "unsigned short int"}
                         and destination_range == (0, 65535)))
                and declarator is not None and declarator.type == "identifier"
                and builtin_type_context_known(target.parent, guards.data, guards.language)
                and builtin_type_context_known(target.parent.parent.parent, guards.data, guards.language)):
            declaration = target.parent
            function = declaration.parent.parent
            if (all(child == target or child == declaration.child_by_field_name("type")
                    or child.type == "comment"
                    or (child.type == "type_qualifier"
                        and guards._node_source(child) in {"const", "volatile"})
                    for child in declaration.named_children)
                    and (byte_negation is None
                         or all(child == target or child == declaration.child_by_field_name("type")
                                or child.type == "comment" for child in declaration.named_children))
                    and all(child in (function.child_by_field_name("type"),
                                      function.child_by_field_name("declarator"),
                                      function.child_by_field_name("body"))
                            or child.type == "comment" for child in function.named_children)):
                for value in range(source_range[0], source_range[1] + 1):
                    complemented = -value if byte_negation is not None else -value - 1
                    if not low <= complemented <= high:
                        return True, IntegerNarrowingResult(
                            narrowing_found=True, source_type="int", dest_type=destination_type,
                            source_width=32, dest_width=destination_width, assign_line=line + 1,
                            witness={variable: value},
                            reasoning=(f"finite LP64 expression model: {variable}={value} "
                                       f"has int {'negation' if byte_negation is not None else 'complement'} "
                                       f"{complemented}, outside "
                                       f"{destination_type} range; not a solver SAT or source proof"),
                        )
                return True, None
        return False, None
    if byte_addition is not None or byte_subtraction is not None:
        from core.smt_solver.integer_types import integer_type
        from .integer_comparison_types import comparison_frame
        from .function_execution_frame import builtin_type_context_known

        increment = (int(byte_subtraction.group(1)) if byte_subtraction is not None
                     else int(next(value for value in byte_addition.groups() if value is not None)))
        adjustment = -increment if byte_subtraction is not None else increment
        source_kind = integer_type(source_type, "lp64")
        destination_kind = integer_type(destination_type, "lp64")
        literal_kind = integer_type("int", "lp64")
        target = guards._initializer_at(line, column)
        declarator = target.child_by_field_name("declarator") if target is not None else None
        if (1 <= increment <= 32767 and source_kind is not None and source_kind.width == 8
                and source_kind.promoted_signed and source_kind.promoted_width == 32
                and source_range == ((-128, 127) if source_kind.signed else (0, 255))
                and destination_kind is not None and destination_kind.width == 16
                and "short" in destination_type.split()
                and declarator is not None and declarator.type == "identifier"
                and builtin_type_context_known(target.parent, guards.data, guards.language)
                and builtin_type_context_known(target.parent.parent.parent, guards.data, guards.language)):
            common = comparison_frame(source_kind, literal_kind)
            if (common.width == 32 and common.signed
                    and -(1 << 31) <= source_range[0] + adjustment
                    and source_range[1] + adjustment < (1 << 31)):
                description = (f"minus {increment} gives int difference"
                               if byte_subtraction is not None else f"plus {increment} gives int sum")
                for value in range(source_range[0], source_range[1] + 1):
                    total = value + adjustment
                    if not low <= total <= high:
                        return True, IntegerNarrowingResult(
                            narrowing_found=True, source_type="int", dest_type=destination_type,
                            source_width=32, dest_width=destination_width, assign_line=line + 1,
                            witness={variable: value},
                            reasoning=(f"finite LP64 expression model: {variable}={value} "
                                       f"{description} {total}, outside "
                                       f"{destination_type} range; not a solver SAT or source proof"),
                        )
                return True, None
        return False, None
    if byte_product is not None or byte_left_shift is not None:
        from core.smt_solver.integer_types import integer_type
        from .integer_comparison_types import comparison_frame
        from .function_execution_frame import builtin_type_context_known

        shift_count = None
        if byte_left_shift is not None:
            shift_count = int(byte_left_shift.group(1))
            # Keep the existing positive-factor cap; bound before exponentiation.
            if not 0 <= shift_count <= 14:
                return False, None
            factor = 2 ** shift_count
        else:
            factor = int(next(value for value in byte_product.groups() if value is not None))
        source_kind = integer_type(source_type, "lp64")
        destination_kind = integer_type(destination_type, "lp64")
        literal_kind = integer_type("int", "lp64")
        target = guards._initializer_at(line, column)
        declarator = target.child_by_field_name("declarator") if target is not None else None
        if (1 <= factor <= 32767 and source_kind is not None and source_kind.width == 8
                and (byte_left_shift is None or not source_kind.signed)
                and source_kind.promoted_signed and source_kind.promoted_width == 32
                and source_range == ((-128, 127) if source_kind.signed else (0, 255))
                and destination_kind is not None and destination_kind.width == 16
                and "short" in destination_type.split()
                and declarator is not None and declarator.type == "identifier"
                and builtin_type_context_known(target.parent, guards.data, guards.language)
                and builtin_type_context_known(target.parent.parent.parent, guards.data, guards.language)):
            common = comparison_frame(source_kind, literal_kind)
            if (common.width == 32 and common.signed
                    and -(1 << 31) <= source_range[0] * factor
                    and source_range[1] * factor < (1 << 31)):
                description = (f"left shift {shift_count} gives int result"
                               if byte_left_shift is not None else f"times {factor} gives int product")
                for value in range(source_range[0], source_range[1] + 1):
                    product = value * factor
                    if not low <= product <= high:
                        return True, IntegerNarrowingResult(
                            narrowing_found=True, source_type="int", dest_type=destination_type,
                            source_width=32, dest_width=destination_width, assign_line=line + 1,
                            witness={variable: value},
                            reasoning=(f"finite LP64 expression model: {variable}={value} "
                                       f"{description} {product}, outside "
                                       f"{destination_type} range; not a solver SAT or source proof"),
                        )
                return True, None
        return False, None
    if zero_product is not None:
        from .function_execution_frame import builtin_type_context_known

        target = guards._initializer_at(line, column)
        declarator = target.child_by_field_name("declarator") if target is not None else None
        if (low <= 0 <= high and declarator is not None and declarator.type == "identifier"
                and builtin_type_context_known(target.parent, guards.data, guards.language)
                and builtin_type_context_known(target.parent.parent.parent, guards.data, guards.language)):
            return True, None
        return False, None
    if boolean_cast is not None:
        from .function_execution_frame import builtin_type_context_known

        target = guards._initializer_at(line, column)
        # The complete builtin conversion supplies 0/1. Keep the existing
        # C macro-context check and the shared scalar-parameter restrictions.
        if (target is not None and low <= 0 and high >= 1
                and builtin_type_context_known(target.parent, guards.data, guards.language)):
            return True, None
        return False, None
    if unsigned_shift is not None:
        from core.smt_solver.integer_types import integer_type

        kind = integer_type(source_type, "lp64")
        count = int(unsigned_shift.group(1))
        # Only the existing diagnostic LP64 builtin unsigned value model.
        # A shift count is checked against the promoted left operand width.
        if (kind is not None and not kind.signed and kind.width > 1
                and 0 <= count < kind.promoted_width and low <= 0
                and source_range[1] >> count <= high):
            return True, None
        return False, None
    if unsigned_arithmetic is not None:
        operator, divisor = unsigned_arithmetic.groups()
        divisor = int(divisor)
        signed_short_quotient = re.fullmatch(
            rf"{name}\s*/\s*(0|[1-9][0-9]{{0,4}})", rhs.strip(),
        )
        if signed_short_quotient is not None and 0 < divisor <= 32767:
            from core.smt_solver.integer_types import integer_type
            from .integer_comparison_types import comparison_frame
            from .function_execution_frame import builtin_type_context_known

            source_kind = integer_type(source_type, "lp64")
            destination_kind = integer_type(destination_type, "lp64")
            literal_kind = integer_type("int", "lp64")
            target = guards._initializer_at(line, column)
            declarator = target.child_by_field_name("declarator") if target is not None else None
            if (source_kind is not None and source_kind.signed and source_kind.width == 16
                    and "short" in source_type.split()
                    and source_kind.promoted_signed and source_kind.promoted_width == 32
                    and source_range == (-32768, 32767)
                    and destination_kind is not None
                    and declarator is not None and declarator.type == "identifier"
                    and builtin_type_context_known(target.parent, guards.data, guards.language)
                    and builtin_type_context_known(target.parent.parent.parent, guards.data, guards.language)):
                common = comparison_frame(source_kind, literal_kind)
                if common.width == 32 and common.signed:
                    # Positive division is monotone. Negate a positive
                    # magnitude quotient for C truncation toward zero.
                    minimum = -((-source_range[0]) // divisor)
                    maximum = source_range[1] // divisor
                    if low <= minimum <= maximum <= high:
                        return True, None
                    if (destination_kind.width == 16 and not destination_kind.signed
                            and "short" in destination_type.split() and destination_width == 16
                            and destination_range == (0, 65535) and minimum < low):
                        declaration = target.parent
                        function = declaration.parent.parent
                        # Positive emission needs a plain known declaration
                        # and header. Unknown modifiers cannot borrow widths.
                        if (all(child == target
                                or child == declaration.child_by_field_name("type")
                                or child.type == "comment"
                                or (child.type == "type_qualifier"
                                    and guards._node_source(child) in {"const", "volatile"})
                                for child in declaration.named_children)
                                and all(child in (function.child_by_field_name("type"),
                                                  function.child_by_field_name("declarator"),
                                                  function.child_by_field_name("body"))
                                        or child.type == "comment"
                                        for child in function.named_children)):
                            return True, IntegerNarrowingResult(
                                narrowing_found=True, source_type="int", dest_type=destination_type,
                                source_width=32, dest_width=16, assign_line=line + 1,
                                witness={variable: source_range[0]},
                                reasoning=(f"finite LP64 expression model: {variable}={source_range[0]} "
                                           f"divided by {divisor} truncates toward zero to int quotient "
                                           f"{minimum}, outside {destination_type} range; "
                                           "not a solver SAT or source proof"),
                            )
        byte_unsigned_remainder = re.fullmatch(
            rf"{name}\s*%\s*(0|[1-9][0-9]{{0,4}})[uU]", rhs.strip(),
        )
        if byte_unsigned_remainder is not None and 0 < divisor <= 32767:
            from core.smt_solver.integer_types import integer_type
            from .integer_comparison_types import comparison_frame
            from .function_execution_frame import builtin_type_context_known

            source_kind = integer_type(source_type, "lp64")
            destination_kind = integer_type(destination_type, "lp64")
            literal_kind = integer_type("unsigned int", "lp64")
            target = guards._initializer_at(line, column)
            declarator = target.child_by_field_name("declarator") if target is not None else None
            if (source_kind is not None and source_kind.signed and source_kind.width == 8
                    and source_kind.promoted_signed and source_kind.promoted_width == 32
                    and source_range == (-128, 127)
                    and destination_kind is not None and destination_kind.width == 8
                    and declarator is not None and declarator.type == "identifier"
                    and builtin_type_context_known(target.parent, guards.data, guards.language)
                    and builtin_type_context_known(target.parent.parent.parent, guards.data, guards.language)):
                common = comparison_frame(source_kind, literal_kind)
                if common.width == 32 and not common.signed:
                    for value in range(-128, 128):
                        converted = value % (1 << common.width)
                        remainder = converted % divisor
                        if not low <= remainder <= high:
                            return True, IntegerNarrowingResult(
                                narrowing_found=True, source_type="unsigned int",
                                dest_type=destination_type, source_width=32,
                                dest_width=destination_width, assign_line=line + 1,
                                witness={variable: value},
                                reasoning=(f"finite LP64 expression model: {variable}={value} "
                                           f"promotes then converts to unsigned int {converted}; "
                                           f"remainder {remainder} modulo {divisor} is outside "
                                           f"{destination_type} range; not a solver SAT or source proof"),
                            )
                    return True, None
        unsigned_int_remainder = re.fullmatch(
            rf"{name}\s*%\s*(0|[1-9][0-9]{{0,4}})[uU]", rhs.strip(),
        )
        if unsigned_int_remainder is not None and 0 < divisor <= 32767:
            from core.smt_solver.integer_types import integer_type
            from .integer_comparison_types import comparison_frame
            from .function_execution_frame import builtin_type_context_known

            source_kind = integer_type(source_type, "lp64")
            destination_kind = integer_type(destination_type, "lp64")
            literal_kind = integer_type("unsigned int", "lp64")
            target = guards._initializer_at(line, column)
            declarator = target.child_by_field_name("declarator") if target is not None else None
            if (source_kind is not None and source_kind.signed and source_kind.width in (16, 32)
                    and source_kind.promoted_signed and source_kind.promoted_width == 32
                    and source_range == ((-32768, 32767) if source_kind.width == 16
                                         else (-2147483648, 2147483647))
                    and destination_kind is not None
                    and declarator is not None and declarator.type == "identifier"
                    and builtin_type_context_known(target.parent, guards.data, guards.language)
                    and builtin_type_context_known(target.parent.parent.parent, guards.data, guards.language)):
                common = comparison_frame(source_kind, literal_kind)
                # Only an established unsigned32 common frame can discard
                # the negative signed envelope. Long64 remains outside it.
                if common.width == 32 and not common.signed and low <= 0 <= divisor - 1 <= high:
                    return True, None
        if operator == "%" and source_range[0] < 0 and 0 < divisor <= 32767:
            from .function_execution_frame import builtin_type_context_known

            target = guards._initializer_at(line, column)
            declarator = target.child_by_field_name("declarator") if target is not None else None
            # The symmetric envelope also encloses unsigned-literal
            # conversions; do not clip it to the original signed range.
            if (low <= -(divisor - 1) and divisor - 1 <= high
                    and declarator is not None and declarator.type == "identifier"
                    and builtin_type_context_known(target.parent, guards.data, guards.language)
                    and builtin_type_context_known(target.parent.parent.parent, guards.data, guards.language)):
                return True, None
            signed_short_remainder = re.fullmatch(
                rf"{name}\s*%\s*(0|[1-9][0-9]{{0,4}})", rhs.strip(),
            )
            if signed_short_remainder is not None and 2 <= divisor <= 32767:
                from core.smt_solver.integer_types import integer_type
                from .integer_comparison_types import comparison_frame
                from .function_execution_frame import builtin_type_context_known

                remainder_source = integer_type(source_type, "lp64")
                remainder_destination = integer_type(destination_type, "lp64")
                remainder_literal = integer_type("int", "lp64")
                remainder_target = guards._initializer_at(line, column)
                remainder_declarator = remainder_target.child_by_field_name("declarator") if remainder_target is not None else None
                if (remainder_source is not None and remainder_source.signed
                        and remainder_source.width == 16 and "short" in source_type.split()
                        and remainder_source.promoted_signed and remainder_source.promoted_width == 32
                        and source_range == (-32768, 32767)
                        and remainder_destination is not None and remainder_destination.width == 16
                        and not remainder_destination.signed and "short" in destination_type.split()
                        and destination_width == 16 and destination_range == (0, 65535)
                        and remainder_declarator is not None and remainder_declarator.type == "identifier"
                        and builtin_type_context_known(remainder_target.parent, guards.data, guards.language)
                        and builtin_type_context_known(remainder_target.parent.parent.parent, guards.data, guards.language)):
                    declaration = remainder_target.parent
                    function = declaration.parent.parent
                    remainder_common = comparison_frame(remainder_source, remainder_literal)
                    if (remainder_common.width == 32 and remainder_common.signed
                            and all(child == remainder_target
                                    or child == declaration.child_by_field_name("type")
                                    or child.type == "comment"
                                    or (child.type == "type_qualifier"
                                        and guards._node_source(child) in {"const", "volatile"})
                                    for child in declaration.named_children)
                            and all(child in (function.child_by_field_name("type"),
                                              function.child_by_field_name("declarator"),
                                              function.child_by_field_name("body"))
                                    or child.type == "comment"
                                    for child in function.named_children)):
                        return True, IntegerNarrowingResult(
                            narrowing_found=True, source_type="int", dest_type=destination_type,
                            source_width=32, dest_width=16, assign_line=line + 1,
                            witness={variable: -1},
                            reasoning=(f"finite LP64 expression model: {variable}=-1 "
                                       f"has int remainder -1 modulo {divisor}, outside "
                                       f"{destination_type} range; not a solver SAT or source proof"),
                        )
            return False, None
        # For unsigned values and a positive representable literal, C's
        # integer promotions preserve these nonnegative operand values.
        # Keep signed operands, zero/large divisors and unknown syntax out.
        if source_range[0] >= 0 and 0 < divisor <= 32767 and low <= 0:
            maximum = (source_range[1] // divisor if operator == "/"
                       else min(source_range[1], divisor - 1))
            if maximum <= high:
                return True, None
        return False, None
    if selected is not None:
        operator, bound, alternative = selected.groups()
        bound, alternative = int(bound), int(alternative)
        maximum = bound if operator == "<=" else bound - 1
        # In the admitted nonnegative parameter model, n < 0 has no
        # consequent values. Only the alternative can reach the conversion.
        if (source_range[0] >= 0 and operator == "<" and bound == 0
                and 0 <= alternative <= 32767 and low <= alternative <= high):
            return True, None
        if (source_range[0] >= 0 and 0 <= bound <= 32767
                and 0 <= alternative <= 32767
                and low <= 0 <= maximum <= high and low <= alternative <= high):
            return True, None
        return False, None
    operator, factor = scaled.groups()
    factor = int(factor)
    if not 0 <= factor <= 32767 or low <= factor <= high:
        return False, None
    # Unsuffixed factor and builtin comparison promote to int; <=32767
    # fits every supported C int. Choose an actual parameter value making
    # the comparison true, rather than querying the unscaled wide operand.
    for value in (0, 1, -1):
        if not source_range[0] <= value <= source_range[1]:
            continue
        truth = {"!=": value != 0, "==": value == 0, ">=": value >= 0,
                 "<=": value <= 0, ">": value > 0, "<": value < 0}[operator]
        if truth:
            return True, IntegerNarrowingResult(
                narrowing_found=True, source_type="int", dest_type=destination_type,
                source_width=_type_to_width("int"), dest_width=destination_width,
                assign_line=line + 1, witness={variable: value},
                reasoning=(f"builtin Boolean result 1 multiplied by {factor} gives {factor}, "
                           f"outside {destination_type} range at line {line + 1}; "
                           "finite expression model, not an unrestricted-operand SMT witness"),
            )
    return False, None


def check_integer_narrowing(
    source: str, *, function_name: str | None = None, language: str | None = None,
) -> IntegerNarrowingResult:
    """Collect narrowing candidates, optionally for one named function.

    Named probes require a unique parsed definition. An unresolved scope
    supplies no observation and cannot refute a source-level claim.
    """
    from .safety_contract import assert_boost_only
    assert_boost_only("condition_smt")

    from core.source.lines import split_lines
    from .source_view import sanitized_view
    from .initializer import initializer_text
    from .narrowing_guards import NarrowingGuardContext, integer_range

    if language is None:
        go_view = sanitized_view(source, language="go")
        rows = (islice(iter_source_lines(go_view), 30)
                if _NARROW_TYPE_IMPL(go_view) is str and split_lines is _NARROW_LINES_IMPL
                else split_lines(go_view)[:30])
        language = "go" if any(_SMT_GO_DECL_RE.match(line) for line in rows) else "c"
    if language not in {"c", "cpp", "go"}:
        return IntegerNarrowingResult(reasoning="unsupported narrowing source language")
    raw_source = source
    source = sanitized_view(source, language=language)
    if language == "go":
        if function_name is not None:
            from .probe_function_scope import go_function_scope
            go_scope = go_function_scope(source, function_name)
            if go_scope.status != "selected":
                return IntegerNarrowingResult(reasoning=f"requested function scope {go_scope.status}")
            source = go_scope.source_span(source)
        from .go_narrowing_guards import GoNarrowingGuardContext

        context = GoNarrowingGuardContext(raw_source)
        legacy = _check_integer_narrowing_go(split_lines(source), origin_context=context)
        if legacy.narrowing_found:
            return legacy
        for variable, destination, width, line in context.atoi_returns(function_name, _GO_TYPE_WIDTHS):
            return IntegerNarrowingResult(
                narrowing_found=True, source_type="int", dest_type=destination,
                source_width=64, dest_width=width, assign_line=line,
                reasoning=(f"'{variable}' from a syntax-bound strconv.Atoi origin narrowed "
                           f"to {destination} ({width}-bit) by direct return at line {line} "
                           "without a recognized stable full-range guard under the diagnostic "
                           "64-bit int model"),
            )
        return legacy

    lines = split_lines(source)
    guards = NarrowingGuardContext(source, language=language)
    scope = guards.function_scope(function_name) if function_name is not None else None
    if scope is not None and scope.status != "selected":
        return IntegerNarrowingResult(reasoning=f"requested function scope {scope.status}")
    fallback_types = None

    sites = guards.initializers()
    if sites is None:
        # A missing or failed parse retains the existing lexical diagnostic
        # fallback, without borrowing parsed guards or verification authority.
        sites = (
            (m.group(1).strip(), m.group(2), i, m.end(), initializer_text(line[m.end():]))
            for i, line in enumerate(lines)
            if not line.lstrip().startswith(("//", "/*"))
            for m in _NARROWING_ASSIGN_RE.finditer(line)
        )
    for dest_type, dest_var, i, column, rhs in sites:
        if scope is not None and not guards.in_function(i, column, scope):
            continue
        dest_width = _type_to_width(dest_type)
        if not dest_width:
            continue

        bindings = guards.visible_types(i, column)
        if bindings is None:
            # Preserve diagnostic leads when syntax is unavailable; this
            # fallback never earns guard credit or verification authority.
            if fallback_types is None:
                fallback_types = {**_extract_param_types(source), **_extract_local_decls(lines)}
            bindings = fallback_types
        for src_var, src_type in bindings.items():
            src_width = _type_to_width(src_type) if src_type else None
            if not src_width:
                continue
            if src_var == dest_var:
                continue
            if re.search(rf"\b{re.escape(src_var)}\b", rhs):
                handled, expression_result = _narrowing_result_override(
                    guards, src_var, src_type, integer_range(src_type, src_width),
                    dest_type, dest_width, integer_range(dest_type, dest_width), i, column, rhs,
                )
                if handled:
                    if expression_result is not None:
                        return expression_result
                    continue
                if src_width <= dest_width:
                    continue
                if guards.protects(
                    src_var, i, column, integer_range(src_type, src_width),
                    integer_range(dest_type, dest_width), src_type,
                ):
                    continue
                # Grouping preserves a value use; calls and unevaluated
                # operands need syntax-aware filtering. Reuse the guard
                # context's bounded parse rather than stripping parentheses.
                if not guards.may_use_value(src_var, i, column):
                    continue

                # A complete scalar mask initializer supplies the masked value,
                # not the unrestricted source variable queried below. Admit only
                # small decimal, hex and octal literals with standard suffixes;
                # other expressions retain diagnostic behavior.
                mask_operator = r"(?:&|\bbitand\b)" if language == "cpp" else "&"
                mask = re.fullmatch(
                    rf"{re.escape(src_var)}\s*{mask_operator}\s*(0|[1-9][0-9]{{0,19}})"
                    r"(?:[uU](?:[lL]|ll|LL)?|(?:[lL]|ll|LL)[uU]?)?",
                    rhs.strip(),
                )
                if mask is None:
                    mask = re.fullmatch(
                        r"(0|[1-9][0-9]{0,19})(?:[uU](?:[lL]|ll|LL)?|(?:[lL]|ll|LL)[uU]?)?"
                        rf"\s*{mask_operator}\s*{re.escape(src_var)}",
                        rhs.strip(),
                    )
                mask_value = int(mask.group(1)) if mask is not None else None
                if mask is None:
                    # Bounded ASCII hex magnitude and a separately validated standard
                    # suffix supplement the existing decimal path.
                    standard_suffix = r"(?:[uU](?:[lL]|ll|LL)?|(?:[lL]|ll|LL)[uU]?)?"
                    hex_mask = re.fullmatch(
                        rf"{re.escape(src_var)}\s*{mask_operator}\s*(0[xX][0-9a-fA-F]{{1,20}}){standard_suffix}",
                        rhs.strip(),
                    )
                    if hex_mask is None:
                        hex_mask = re.fullmatch(
                            rf"(0[xX][0-9a-fA-F]{{1,20}}){standard_suffix}\s*{mask_operator}\s*{re.escape(src_var)}",
                            rhs.strip(),
                        )
                    if hex_mask is not None:
                        from .integer_literals import integer_literal_value

                        mask_value = integer_literal_value(hex_mask.group(1))
                    if mask_value is None:
                        # Complete octal magnitude and standard suffix use the same
                        # small bound; invalid digits and suffixes stay unmodeled.
                        octal_mask = re.fullmatch(
                            rf"{re.escape(src_var)}\s*{mask_operator}\s*(0[0-7]{{1,20}}){standard_suffix}",
                            rhs.strip(),
                        )
                        if octal_mask is None:
                            octal_mask = re.fullmatch(
                                rf"(0[0-7]{{1,20}}){standard_suffix}\s*{mask_operator}\s*{re.escape(src_var)}",
                                rhs.strip(),
                            )
                        if octal_mask is not None:
                            mask_value = int(octal_mask.group(1), 8)
                destination_range = integer_range(dest_type, dest_width)
                if (mask_value is not None and destination_range is not None
                        and destination_range[0] <= 0
                        and 0 <= mask_value <= min(destination_range[1], 32767)):
                    continue

                z3_result = _try_z3_integer_narrowing(
                    src_var, src_type, dest_type,
                    src_width, dest_width, i + 1,
                )
                if z3_result is not None:
                    return z3_result

                return IntegerNarrowingResult(
                    narrowing_found=True,
                    source_type=src_type,
                    dest_type=dest_type,
                    source_width=src_width,
                    dest_width=dest_width,
                    assign_line=i + 1,
                    reasoning=(
                        f"'{src_var}' ({src_type}, {src_width}-bit) "
                        f"narrowed to '{dest_var}' ({dest_type}, "
                        f"{dest_width}-bit) at line {i + 1} "
                        f"without bounds check"
                    ),
                )

    return IntegerNarrowingResult(
        reasoning="no unchecked integer narrowing found",
    )


def _type_to_width(type_str: str) -> int | None:
    """Map a C type string to its width in bits."""
    normalized = " ".join(type_str.split())
    width = _TYPE_WIDTHS.get(normalized)
    if width is not None:
        return width
    if not set(normalized.split()) <= {"signed", "unsigned", "char", "short", "int", "long"}:
        return None
    from core.smt_solver.integer_types import integer_type

    # Retain this diagnostic checker's existing LP64 assumptions; the formal
    # source arithmetic model requires its own explicit target ABI.
    kind = integer_type(normalized, "lp64")
    return kind.width if kind is not None else None


_GO_TYPE_WIDTHS: dict[str, int] = {
    "byte": 8, "uint8": 8, "int8": 8,
    "uint16": 16, "int16": 16,
    "uint32": 32, "int32": 32, "rune": 32,
    "uint64": 64, "int64": 64,
    "int": 64, "uint": 64, "uintptr": 64,
}

# \b pins the assignee to a token start: an unpinned leading word
# run re-scans every suffix of a long hostile word — quadratic.
_GO_CAST_RE = re.compile(
    r"\b(\w+)\s*(?::?=)\s*((?:u?int(?:8|16|32|64)?|byte|rune|uint|uintptr))\s*\(\s*(\w+)\s*\)"
)

# The optional second assignee gates its own trailing whitespace
# ((?:,\s*\w+\s*)?): the naive ``\s*(?:,\s*\w+)?\s*`` put two
# whitespace spans around it — quadratic on an assignment line
# ending in a whitespace run.
# \b pins the assignee to a token start (see _GO_CAST_RE).
_GO_ATOI_RE = re.compile(
    r"\b(\w+)\s*(?:,\s*\w+\s*)?(?::?=)\s*strconv\.(?:Atoi|ParseInt|ParseUint)\s*\("
)

def _go_narrowing_binding_index(guards, nodes):
    """Finite lexical declaration index, without Go type inference."""
    regions = {"block", "function_declaration", "method_declaration", "func_literal",
               "if_statement", "for_statement", "expression_switch_statement", "type_switch_statement",
               "expression_case", "type_case", "communication_case"}
    bindings = {}
    for node in nodes:
        region = node.parent
        while region is not None and region.type not in regions:
            region = region.parent
        for name in guards._binding_names(node):
            if name.type == "identifier" and region is not None:
                bindings.setdefault(guards._node_source(name), []).append((node, region))
    return bindings


def _go_narrowing_known_lossless_binding(guards, calls, bindings, declared, *,
                                        line, column, variable, destination_type, dest_range):
    """Refine a lexical lead only for a fitting explicit builtin storage range.

    Unknown identity/types retain the diagnostic. This is no safety proof.
    """
    matches = calls.get((line, column, destination_type), ())
    candidates = bindings.get(variable, ())
    if declared is None or len(matches) != 1 or len(candidates) > 64:
        return False
    target = matches[0]
    ancestors = set()
    current = target
    while current is not None:
        ancestors.add(current)
        current = current.parent
    visible = [(node, region) for node, region in candidates
               if region in ancestors and (node.end_byte <= target.start_byte
                   or node.type in {"parameter_declaration", "variadic_parameter_declaration"})]
    if not visible:
        return False
    node, _ = min(visible, key=lambda pair: (pair[1].end_byte - pair[1].start_byte,
                                            -pair[0].start_byte))
    if node.type in {"parameter_declaration", "var_spec"}:
        kind = guards._node_source(node.child_by_field_name("type"))
    elif node.type == "short_var_declaration":
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if (left is None or right is None or len(left.named_children) != 1
                or left.named_children[0].type != "identifier"
                or guards._node_source(left.named_children[0]) != variable
                or len(right.named_children) != 1):
            return False
        value = right.named_children[0]
        if value.type != "call_expression":
            return False
        function, arguments = value.child_by_field_name("function"), value.child_by_field_name("arguments")
        if (function is None or function.type != "identifier" or arguments is None
                or len(arguments.named_children) != 1):
            return False
        kind = guards._node_source(function)
    else:
        return False
    # Full raw-source declaration authority must exclude competing builtin
    # spellings even when a named probe masks neighboring declarations.
    if kind not in {"int8", "int16", "int32", "int64", "uint8", "uint16", "uint32", "uint64", "byte", "rune"} or kind in declared or destination_type in declared:
        return False
    width = _GO_TYPE_WIDTHS[kind]
    unsigned = kind.startswith("uint") or kind == "byte"
    source_range = ((0, (1 << width) - 1) if unsigned
                    else (-(1 << (width - 1)), (1 << (width - 1)) - 1))
    return dest_range[0] <= source_range[0] and source_range[1] <= dest_range[1]


def _check_integer_narrowing_go(lines: list[str], *, origin_context=None) -> IntegerNarrowingResult:
    """Go-specific integer narrowing via explicit type casts."""
    from .go_narrowing_guards import GoNarrowingGuardContext

    from .narrowing_guards import _nodes

    source = "\n".join(lines)
    guards = GoNarrowingGuardContext(source)
    root = guards._return_root()
    nodes = list(_nodes(root)) if root is not None else None
    calls: dict[tuple[int, int, str], list[Node]] = {}
    for node in nodes or ():
        if node.type == "call_expression":
            key = (node.start_point[0] + guards._line_bias, node.start_point[1],
                   guards._node_source(node.child_by_field_name("function")))
            calls.setdefault(key, []).append(node)
    bindings = _go_narrowing_binding_index(guards, nodes or ())
    authority = origin_context._return_root() if origin_context is not None else None
    declared = ({origin_context._node_source(name)
                 for item in _nodes(authority) for name in origin_context._binding_names(item)}
                if authority is not None else None)
    if declared is not None:
        for item in _nodes(authority):
            if item.type == "import_spec":
                name = origin_context._node_source(item.child_by_field_name("name"))
                if name == ".":
                    declared = None
                    break
                if name:
                    declared.add(name)
    prefix = source[:len(source) - len(source.lstrip(" \t\r\n"))]
    first_column = len(prefix.rsplit("\n", 1)[-1].encode())
    wide_vars: dict[str, tuple[str, int]] = {}

    for i, line in enumerate(lines):
        for am in _GO_ATOI_RE.finditer(line):
            wide_vars[am.group(1)] = ("int", 64)

    for i, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith("//"):
            continue

        for cm in _GO_CAST_RE.finditer(line):
            dest_type = cm.group(2)
            src_var = cm.group(3)

            dest_width = _GO_TYPE_WIDTHS.get(dest_type)
            if not dest_width:
                continue

            src_info = wide_vars.get(src_var)
            if not src_info:
                continue
            src_type, src_width = src_info
            if src_width <= dest_width:
                continue

            unsigned = dest_type.startswith("uint") or dest_type in {"byte", "uintptr"}
            dest_range = ((0, (1 << dest_width) - 1) if unsigned
                          else (-(1 << (dest_width - 1)), (1 << (dest_width - 1)) - 1))
            column = len(line[:cm.start(2)].encode()) - (first_column if i == guards._line_bias else 0)
            if _go_narrowing_known_lossless_binding(guards, calls, bindings, declared,
                                                   line=i, column=column, variable=src_var,
                                                   destination_type=dest_type, dest_range=dest_range):
                continue
            if guards.protects(line=i, variable=src_var, destination_type=dest_type,
                               source_range=(-(1 << (src_width - 1)), (1 << (src_width - 1)) - 1),
                               dest_range=dest_range):
                continue

            return IntegerNarrowingResult(
                narrowing_found=True,
                source_type=src_type,
                dest_type=dest_type,
                source_width=src_width,
                dest_width=dest_width,
                assign_line=i + 1,
                reasoning=(
                    f"'{src_var}' ({src_type}, {src_width}-bit) narrowed "
                    f"to {dest_type} ({dest_width}-bit) via explicit cast "
                    f"at line {i + 1} without a recognized stable full-range guard "
                    f"under the diagnostic {src_width}-bit int model"
                ),
            )

    return IntegerNarrowingResult(
        reasoning="no unchecked integer narrowing found",
    )


def _extract_param_types(source: str) -> dict[str, str]:
    """Extract parameter name → type from function signature."""
    results: dict[str, str] = {}
    # The window matches the scanned 500-char signature slice; an
    # unbounded interior re-scans from every '(' — quadratic.
    sig_match = _SMT_PARAM_LIST_RE.search(source[:500])
    if not sig_match:
        return results
    params_str = sig_match.group(0)[1:-1]
    for param in params_str.split(","):
        param = param.strip()
        parts = param.rsplit(None, 1)
        if len(parts) == 2:
            type_str = parts[0].replace("*", "").strip()
            name = parts[1].replace("*", "").strip()
            if name and type_str:
                results[name] = type_str
    return results


def _extract_local_decls(lines: list[str]) -> dict[str, str]:
    """Extract local variable declarations with types."""
    results: dict[str, str] = {}
    for line in lines:
        for m in _NARROWING_ASSIGN_RE.finditer(line):
            results[m.group(2)] = m.group(1).strip()
    return results


# ------------------------------------------------------------------
# Parsed-integer width contract
# ------------------------------------------------------------------

# Text-to-integer parse calls whose results are attacker-influenceable
# whenever the parsed text is: Go strconv (stdlib) and the C libc
# strto*/ato* family. Target-specific parse wrappers are NOT listed —
# they arrive via the learned vocabulary, never hardcoded.
_PARSED_INT_ASSIGN_RES: tuple[re.Pattern, ...] = (
    # Same gated-assignee respelling as _GO_ATOI_RE above; \b pins
    # the assignee to a token start (unpinned word runs re-scan
    # every suffix of a long hostile word — quadratic).
    re.compile(
        r"\b(\w+)\s*(?:,\s*\w+\s*)?(?::?=)\s*"
        r"strconv\.(?:Atoi|ParseInt|ParseUint)\s*\(",
    ),
    # The cast interior subsumes its leading whitespace
    # ([\w\s*] includes whitespace): the naive ``\(\s*[\w\s*]+``
    # overlapped two unbounded spans — quadratic on a cast-opening
    # line ending in a whitespace run. Same language. \b pins the
    # assignee to a token start.
    re.compile(
        r"\b(\w+)\s*=\s*(?:\([\w\s*]+\)\s*)?"
        r"(?:strtou?ll?|strtou?l|atoi|atoll?|strtou?imax|strtoumax)"
        r"\s*\(",
    ),
)

# Ordering comparisons only: an equality test (``n == 0`` / ``n != 0``)
# establishes no bound, so it does not discharge the width contract (a
# directive value can pass ``n == 0`` and still overflow the consumer's
# 32-bit storage).
# Match whole ordering tokens, never fragments of shifts, compound
# assignments, or member arrows. The trailing boundary also prevents
# backtracking from <=/>= to a bare operator inside a longer token.
_PARSED_INT_ORDER_OP = r"(?<![<>=!-])(?:<=|>=|<|>)(?![<>=])"
_PARSED_INT_COMPARE_TEMPLATE = (
    r"\b{var}\b\s*" + _PARSED_INT_ORDER_OP
    + "|" + _PARSED_INT_ORDER_OP + r"\s*\b{var}\b"
)

# Name run bounded — same boundary-fill rationale as the call
# scans (separator fills keep \b live; unbounded runs re-scan per
# planted head).
_PARSED_INT_CALL_ARG_RE = re.compile(
    r"\b([A-Za-z_][\w.]{0,128})\s*\(([^()]*)\)")

# A direct text-to-integer parse call anywhere in a function body marks
# that function as a parse WRAPPER: callers receive text-derived
# integers from it without ever naming strconv/strto* themselves.
_PARSE_CALL_BODY_RE = re.compile(
    r"strconv\.(?:Atoi|ParseInt|ParseUint)\s*\(|"
    r"\b(?:strtou?ll?|strtou?l|atoi|atoll?|strtou?imax|strtoumax)\s*\(",
)

_GO_FUNC_DEF_RE = re.compile(r"^func\s+(?:\([^)]*\)\s*)?(\w+)\s*\(")
# Bounded head window: the unbounded lazy head overlapped the star
# run and the name on word/star chars — quadratic even at the
# anchored match call. 256 chars sits far above real C heads.
_C_FUNC_DEF_RE = re.compile(
    r"^[A-Za-z_][\w\s*]{0,256}?\**(\w+)\s*\(",
)
_C_KEYWORD_STARTS = ("if", "for", "while", "switch", "return", "else")

_PARSED_INT_SKIP_NAMES = frozenset({"_", "err", "ok"})

# Bare numeric/string conversions: consumers only in the sense of
# syntax. Inside a return statement they are the producer idiom.
_CAST_CONSUMERS = frozenset({
    "int", "int8", "int16", "int32", "int64",
    "uint", "uint8", "uint16", "uint32", "uint64",
    "uintptr", "byte", "rune", "float32", "float64", "string",
})


def derive_parse_wrappers(file_text: str) -> frozenset:
    """Names of functions in *file_text* whose bodies contain a direct
    text-to-integer parse call.

    File-local and mechanical — the wrapper vocabulary is derived from
    the analysed file itself, never from a hardcoded name list. Walks
    each parse-call line back to the nearest enclosing function
    definition (Go ``func`` at column 0, or a C-style definition at
    column 0).
    """
    lines = file_text.split("\n")  # line-model: callers deliver \n-model text (universal-newline reads / split_lines span joins)
    wrappers: set[str] = set()
    for i, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith(("//", "/*", "#", "*")):
            continue
        if not _PARSE_CALL_BODY_RE.search(line):
            continue
        for j in range(i, -1, -1):
            m = _GO_FUNC_DEF_RE.match(lines[j])
            if m:
                wrappers.add(m.group(1))
                break
            if lines[j].startswith("}"):
                break
            if lines[j][:1].isalpha() and not lines[j].startswith(
                _C_KEYWORD_STARTS,
            ):
                mc = _C_FUNC_DEF_RE.match(lines[j])
                if mc:
                    wrappers.add(mc.group(1))
                    break
    return frozenset(w for w in wrappers if w)


_ASSIGN_LINE_RE = re.compile(
    r"^\s*((?:\w+\s*,\s*)*\w+)\s*(?::?=|\+=|-=)\s*(.+)$",
)


def _propagate_parsed_aliases(
    lines: list[str], parsed_vars: dict[str, int],
    original_origins: dict[str, int] | None = None,
) -> None:
    """Extend *parsed_vars* through simple assignments (fixpoint).

    ``line, col = n2, n`` / ``line = n`` / ``exp5 += exp`` — the alias
    carries the text-derived value, so the contract follows it.
    Positional multi-assigns map LHS[i] ← RHS[i]; anything more complex
    taints every LHS name (detection role: over-approximate).

    With *original_origins*, retain each original scan window while also
    finding an earlier alias origin. Only another already-earlier parsed
    name can lower a known destination. Without it, preserve the legacy
    helper behavior, including backward lexical over-approximation.
    """
    if original_origins is not None:
        for var, origin in parsed_vars.items():
            original_origins.setdefault(var, origin)
    for _ in range(3):
        changed = False
        for i, line in enumerate(lines):
            stripped = line.lstrip()
            if stripped.startswith(("//", "/*", "#", "*")):
                continue
            m = _ASSIGN_LINE_RE.match(line)
            if not m:
                continue
            lhs = [v.strip() for v in m.group(1).split(",")]
            rhs = m.group(2)
            rhs_parts = [p.strip() for p in rhs.split(",")]
            if len(rhs_parts) == len(lhs) and len(lhs) > 1:
                pairs = list(zip(lhs, rhs_parts))
            else:
                pairs = [(v, rhs) for v in lhs]
            for var, expr in pairs:
                if var in _PARSED_INT_SKIP_NAMES:
                    continue
                if var in parsed_vars:
                    if original_origins is None or i >= parsed_vars[var]:
                        continue
                    if any(
                        p != var and origin <= i
                        and re.search(rf"\b{re.escape(p)}\b", expr)
                        for p, origin in parsed_vars.items()
                    ):
                        parsed_vars[var] = i
                        changed = True
                    continue
                if any(
                    re.search(rf"\b{re.escape(p)}\b", expr)
                    for p in parsed_vars
                ):
                    parsed_vars[var] = i
                    if original_origins is not None:
                        original_origins.setdefault(var, i)
                    changed = True
        if not changed:
            return


def build_consumer_width_index(
    checklist: dict[str, Any] | None,
) -> dict[str, int]:
    """Narrowest integer parameter width per function, from checklist
    signatures (cross-file: the callee usually lives in another file).

    Best-effort: functions without a parsable signature are absent.
    """
    index: dict[str, int] = {}
    for fi in (checklist or {}).get("files", []):
        for item in fi.get("items", fi.get("functions", [])) or []:
            name = item.get("name") or ""
            sig = item.get("signature") or ""
            if not name or "(" not in sig:
                continue
            inner = sig[sig.find("(") + 1:sig.rfind(")")]
            widths: list[int] = []
            for tok in _SMT_PARAM_SEPARATOR_RE.split(inner):
                for word in tok.split():
                    w = _TYPE_WIDTHS.get(word.strip("*& ")) or \
                        _GO_TYPE_WIDTHS.get(word.strip("*& "))
                    if w:
                        widths.append(w)
            if widths:
                short = name.rsplit(".", 1)[-1]
                index[short] = min(widths)
    return index


def check_parsed_int_contract(
    source: str,
    *,
    consumer_widths: dict[str, int] | None = None,
    parse_wrappers: frozenset | None = None,
) -> IntegerNarrowingResult:
    """Parsed-integer width contract: a value parsed from text flows
    into a consumer without ANY range check.

    Text-derived integers are attacker-influenceable wherever the text
    is; passing one to a callee, index, or arithmetic without a range
    comparison delegates an int-width/semantic contract the local code
    never established (the callee may store it in 32 bits, use it in
    position arithmetic, or loop on it). Detection-role: the result is
    injected as review evidence, never a verdict.

    ``parse_wrappers`` extends the parse-site vocabulary with function
    names derived from the analysed file itself (see
    :func:`derive_parse_wrappers`): a call to a same-file wrapper whose
    body parses text yields text-derived values too — the stdlib idiom
    puts the ``strconv`` call one helper away from the consumer.
    """
    from .safety_contract import assert_boost_only
    assert_boost_only("condition_smt")

    lines = source.split("\n")  # line-model: callers deliver \n-model text (universal-newline reads / split_lines span joins)
    parsed_vars: dict[str, int] = {}
    parse_events: dict[str, set[int]] = {}
    wrapper_re = None
    if parse_wrappers:
        # Bounded assignee loop: the loop and the final name overlap
        # on word chars, so the unbounded spelling cost every split
        # of an assignee run with no '=' — quadratic. Sixteen
        # assignees sits far above real code. \b pins the first
        # assignee to a token start (an unpinned word run re-scans
        # every suffix of a long hostile word).
        wrapper_re = re.compile(
            r"\b((?:\w+\s*,\s*){0,16}\w+)\s*(?::?=)\s*(?:\w+\.)?(?:"
            + "|".join(re.escape(w) for w in sorted(parse_wrappers))
            + r")\s*\(",
        )
    c_visibility = None
    go_err_markers_ok = None
    go_result_visibility = None
    for i, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith(("//", "/*", "#", "*")):
            continue
        for rex in _PARSED_INT_ASSIGN_RES:
            if rex is not _PARSED_INT_ASSIGN_RES[1]:
                m = rex.search(line)
                if rex is _PARSED_INT_ASSIGN_RES[0] and m and m.group(1) == "err":
                    if go_err_markers_ok is None:
                        go_err_markers_ok = "`" not in source and 'R"' not in source
                    if not go_err_markers_ok:
                        continue
                    if go_result_visibility is None:
                        from core.smt_solver.call_arguments import mask_non_code

                        go_visible, go_complete = mask_non_code(source)
                        go_offsets = [0] + [match.end() for match in re.finditer("\n", source)]
                        go_result_visibility = go_visible, go_complete, go_offsets
                    go_visible, go_complete, go_offsets = go_result_visibility
                    go_start = go_offsets[i] + m.start()
                    go_end = go_offsets[i] + m.end()
                    if not go_complete or go_visible[go_start:go_end] != source[go_start:go_end]:
                        continue
                    parsed_vars.setdefault(m.group(1), i)
                    parse_events.setdefault(m.group(1), set()).add(i)
                    continue
                if m and m.group(1) not in ("_", "err"):
                    parsed_vars.setdefault(m.group(1), i)
                    parse_events.setdefault(m.group(1), set()).add(i)
                continue
            for m in rex.finditer(line):
                if c_visibility is None:
                    from core.smt_solver.call_arguments import mask_non_code

                    visible, complete = mask_non_code(source)
                    offsets = [0] + [match.end() for match in re.finditer("\n", source)]
                    c_visibility = visible, complete, offsets
                visible, complete, offsets = c_visibility
                start = offsets[i] + m.start()
                end = offsets[i] + m.end()
                if not complete or visible[start:end] != source[start:end]:
                    continue
                lhs_cursor = start - 1
                while lhs_cursor >= 0 and visible[lhs_cursor] in " \t\r\n\v\f":
                    lhs_cursor -= 1
                if lhs_cursor >= 0 and visible[lhs_cursor] == ".":
                    continue
                parsed_vars.setdefault(m.group(1), i)
                parse_events.setdefault(m.group(1), set()).add(i)
        if wrapper_re:
            m = wrapper_re.search(line)
            if m:
                # A wrapper may return several values; which position
                # carries the parsed int is unknown mechanically, so
                # every named LHS is a candidate (detection role:
                # over-approximate, the range-check pass prunes).
                for var in m.group(1).split(","):
                    var = var.strip()
                    if var and var not in _PARSED_INT_SKIP_NAMES:
                        parsed_vars.setdefault(var, i)
                        parse_events.setdefault(var, set()).add(i)

    if not parsed_vars:
        return IntegerNarrowingResult(
            reasoning="no text-parsed integer variables found",
        )

    original_origins: dict[str, int] = {}
    _propagate_parsed_aliases(lines, parsed_vars, original_origins)

    # Broken-abs idiom on a text-derived integer: ``if n < 0 { n = -n }``
    # negation overflows at the width boundary (-MinInt == MinInt stays
    # negative), so any subsequent upper-bound cap is bypassable. The
    # range-check pass below must NOT clear this shape — the check the
    # code performs is exactly the one the overflow defeats.
    min_guard = _SMT_INTEGER_MIN_RE.search(source)
    for var in parsed_vars:
        neg_re = re.compile(
            rf"\b{re.escape(var)}\s*=\s*-\s*{re.escape(var)}\b",
        )
        for j, line in enumerate(lines):
            if line.lstrip().startswith(("//", "/*", "#", "*")):
                continue
            if neg_re.search(line) and not min_guard:
                return IntegerNarrowingResult(
                    narrowing_found=True,
                    source_type="parsed-int",
                    dest_type="negation",
                    source_width=64,
                    dest_width=64,
                    assign_line=j + 1,
                    reasoning=(
                        f"'{var}' carries a text-parsed integer and is "
                        f"negated onto itself at line {j + 1} "
                        f"(absolute-value idiom) with no MinInt guard: "
                        f"-MinInt overflows back to MinInt and stays "
                        f"negative, so any later upper-bound cap on "
                        f"'{var}' is bypassed at the width boundary"
                    ),
                )

    # Keep every original window first, preserving existing warning selection.
    # An earlier alias must not let an intervening comparison hide a later
    # original parse. At most one extra earliest window is scanned per name;
    # intermediate occurrences remain outside this bounded line model.
    origin_windows = list(original_origins.items())
    origin_windows.extend(
        (var, origin) for var, origin in parsed_vars.items()
        if origin != original_origins[var]
    )
    # Preserve all legacy warning opportunities before additive reparse
    # detection. One additional forward pass per repeatedly parsed name
    # resets its unchecked state on every direct/wrapper parse event;
    # comparisons clear only the current value, including middle parses.
    scan_windows = [(var, origin, False) for var, origin in origin_windows]
    scan_windows.extend(
        (var, min(events), True) for var, events in parse_events.items()
        if len(events) > 1
    )
    for var, assign_idx, reparse_only in scan_windows:
        unchecked_reparse = False
        compare_re = re.compile(
            _PARSED_INT_COMPARE_TEMPLATE.format(var=re.escape(var)),
        )
        for j in range(assign_idx + 1, len(lines)):
            line = lines[j]
            if line.lstrip().startswith(("//", "/*", "#", "*")):
                continue
            if reparse_only:
                if j in parse_events[var]:
                    assign_idx = j
                    unchecked_reparse = True
                    continue
                if not unchecked_reparse:
                    continue
            # This line-model may credit an ordering comparison only after
            # the parse and before a later-line consumer. A future comparison
            # cannot retroactively protect a use already encountered. Keep the
            # existing same-line/branch heuristic; this is not dominance proof.
            if compare_re.search(line):
                if reparse_only:
                    unchecked_reparse = False
                    continue
                break
            consumer = ""
            for cm in _PARSED_INT_CALL_ARG_RE.finditer(line):
                # A condition head is not a value-consuming function call.
                # Nested real calls remain separate matches of this regex.
                if cm.group(1) in {"if", "for", "while", "switch"}:
                    continue
                args = cm.group(2)
                if re.search(rf"\b{re.escape(var)}\b", args):
                    consumer = cm.group(1).rsplit(".", 1)[-1]
                    break
            # Producer idiom: a bare type conversion inside a return
            # statement hands the parsed value to the CALLER — the
            # width/semantic contract is the caller's to discharge, so
            # flagging the helper itself only trains reviewers to
            # dismiss the receipt where it matters.
            if (
                consumer in _CAST_CONSUMERS
                and line.lstrip().startswith("return")
            ):
                continue
            # Bounded, line-scoped subscript windows: real index
            # expressions sit far below 64 chars, while unbounded
            # interiors re-scan a hostile long line from every '['
            # — worse than quadratic. The pre-variable window also
            # excludes '[': with nested subscripts the innermost
            # bracket still witnesses the indexed use, so the
            # detected boolean is unchanged.
            indexed = bool(
                re.search(
                    rf"\[[^][\n]{{0,64}}\b{re.escape(var)}\b[^\]\n]{{0,64}}\]",
                    line,
                ),
            )
            if not consumer and not indexed:
                continue

            width_note = ""
            if consumer and consumer_widths:
                w = consumer_widths.get(consumer)
                if w and w < 64:
                    width_note = (
                        f" — and {consumer}()'s narrowest integer "
                        f"parameter is {w}-bit"
                    )
            sink_desc = (
                f"passed to {consumer}()" if consumer
                else "used as an index"
            )
            return IntegerNarrowingResult(
                narrowing_found=True,
                source_type="parsed-int",
                dest_type=consumer or "index",
                source_width=64,
                dest_width=(consumer_widths or {}).get(consumer, 0) or 0,
                assign_line=j + 1,
                reasoning=(
                    f"'{var}' is parsed from text at line "
                    f"{assign_idx + 1} and {sink_desc} at line {j + 1} "
                    f"with NO range check before this use after the parse"
                    f"{width_note}. Text-derived integers are "
                    f"attacker-influenceable wherever the text is; the "
                    f"consumer's width/semantic contract (32-bit "
                    f"storage, position arithmetic, loop bounds) was "
                    f"never established locally"
                ),
            )

    return IntegerNarrowingResult(
        reasoning="all text-parsed integer consumers follow a range comparison or are unconsumed",
    )


def _try_z3_integer_narrowing(
    var_name: str,
    src_type: str,
    dest_type: str,
    _src_width: int,
    _dest_width: int,
    assign_line: int,
) -> IntegerNarrowingResult | None:
    """Z3 check: can a value outside dest range reach the narrowing?"""
    if not _z3_importable():
        return None
    out = _run_z3_child("integer_narrowing", {
        "var_name": var_name,
        "src_type": src_type,
        "dest_type": dest_type,
        "assign_line": assign_line,
    })
    result = _result_from_child(IntegerNarrowingResult, out)
    # Unknown, unsupported and older statusless results cannot suppress
    # the caller's independently extracted diagnostic candidate.
    if result is None or result.solver_status not in {"sat", "unsat"}:
        return None
    if type(result.narrowing_found) is not bool or result.narrowing_found != (result.solver_status == "sat"):
        return None
    return result


def _z3_integer_narrowing_check(
    var_name: str,
    src_type: str,
    dest_type: str,
    assign_line: int,
) -> IntegerNarrowingResult:
    """Query an unsigned width model, without a source-type or path proof."""
    from core.smt_solver.availability import z3
    from core.smt_solver.session import check_solver, new_solver, solver_reason_unknown

    src_width = _type_to_width(src_type) if isinstance(src_type, str) else None
    dest_width = _type_to_width(dest_type) if isinstance(dest_type, str) else None
    if src_width is None or dest_width is None:
        return IntegerNarrowingResult(
            solver_status="unmodeled",
            reasoning="unsupported type-width model — narrowing check inconclusive",
        )

    solver = new_solver()
    v = z3.BitVec(var_name, src_width)

    max_dest = (1 << dest_width) - 1
    solver.add(z3.UGT(v, max_dest))

    result = check_solver(solver)
    if result == z3.sat:
        model = solver.model()
        witness_val = model[v]
        w: dict[str, Any] = {}
        if witness_val is not None:
            try:
                w[var_name] = witness_val.as_long()
            except AttributeError:
                pass
        return IntegerNarrowingResult(
            narrowing_found=True,
            solver_status="sat",
            source_type=src_type,
            dest_type=dest_type,
            source_width=src_width,
            dest_width=dest_width,
            assign_line=assign_line,
            reasoning=(
                f"Z3 SAT: unsigned width model for {src_type} ({src_width}-bit) "
                f"→ {dest_type} ({dest_width}-bit) can discard high bits "
                f"at line {assign_line}; witness values are unsigned bit patterns"
            ),
            witness=w or None,
        )
    if result != z3.unsat:
        return IntegerNarrowingResult(
            solver_status="unknown", source_type=src_type, dest_type=dest_type,
            source_width=src_width, dest_width=dest_width, assign_line=assign_line,
            reasoning="solver returned unknown — narrowing check inconclusive: " + solver_reason_unknown(solver),
        )
    return IntegerNarrowingResult(
        narrowing_found=False,
        solver_status="unsat",
        reasoning="Z3 UNSAT: unsigned width model cannot discard high bits",
    )


# ---------------------------------------------------------------------------
# Early lock release (check-early-release)
# ---------------------------------------------------------------------------


@dataclass
class EarlyReleaseResult:
    """Result of checking for early lock release (use-after-unlock)."""

    #: False when the detector's prerequisites were absent (no auth
    #: checks / lock acquires / allocations / ... in the source) — the
    #: model did not APPLY, which is not a refutation.  Consumers must
    #: map inapplicable negatives to inconclusive, never to refuted.
    applicable: bool = True
    early_release_found: bool = False
    lock_type: str = ""
    acquire_line: int = 0
    release_line: int = 0
    use_line: int = 0
    variable: str = ""
    reasoning: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "early_release_found": self.early_release_found,
            "reasoning": self.reasoning,
        }
        if not self.applicable:
            d["applicable"] = False
        if str.__len__(self.lock_type):
            d["lock_type"] = self.lock_type
        if int.__bool__(self.acquire_line):
            d["acquire_line"] = self.acquire_line
        if int.__bool__(self.release_line):
            d["release_line"] = self.release_line
        if int.__bool__(self.use_line):
            d["use_line"] = self.use_line
        if str.__len__(self.variable):
            d["variable"] = self.variable
        return d


_GUARD_EXIT_RE = re.compile(
    r"^\s*(?:return\b|goto\s+\w+\s*;)"
)


def _find_scope_unlock(
    lines: list[str],
    acquire_line: int,
    unlock_re: re.Pattern[str],
    search_limit: int = 80,
) -> int | None:
    """Find the scope-ending unlock, skipping guard-exit unlocks.

    A guard-exit unlock is one that (a) is at a deeper brace depth than
    the acquire AND (b) is immediately followed by ``return`` or ``goto``.
    The function leaves the current path inside a conditional, so this
    unlock is not the scope boundary for the happy path.

    An unlock at the same brace depth as the acquire, or one not
    followed by return/goto, is accepted as a scope boundary.

    Returns the line index of the scope-ending unlock, or None.
    """
    acquire_depth = 0
    for k in range(acquire_line + 1):
        acquire_depth += lines[k].count("{") - lines[k].count("}")

    end = min(len(lines), acquire_line + search_limit)
    depth = acquire_depth

    for j in range(acquire_line + 1, end):
        depth += lines[j].count("{") - lines[j].count("}")

        if not unlock_re.search(lines[j]):
            continue

        if depth > acquire_depth:
            is_guard = False
            for look in range(j + 1, min(len(lines), j + 3)):
                stripped = lines[look].lstrip()
                if not stripped or stripped.startswith(("//", "/*")):
                    continue
                if _GUARD_EXIT_RE.match(stripped):
                    is_guard = True
                break

            if is_guard:
                continue

        return j

    return None


def check_early_release(
    source: str,
    vocab: DomainVocabulary = _EMPTY_VOCAB,
) -> EarlyReleaseResult:
    """Detect lock-read-unlock-use patterns (use-after-unlock race).

    Finds cases where a value is read under a lock, the lock is released,
    and the value is then used — creating a race window where another
    thread can invalidate the value between release and use.

    Supports both C (spin_lock/mutex/rcu) and Go (sync.Mutex/RWMutex).
    """
    from .safety_contract import assert_boost_only
    assert_boost_only("condition_smt")
    lines = source.split("\n")  # line-model: callers deliver \n-model text (universal-newline reads / split_lines span joins)
    is_go = any(
        "func " in ln or "package " in ln or ".Lock()" in ln
        for ln in lines[:30]
    )

    if is_go:
        return _check_early_release_go(lines)
    return _check_early_release_c(lines, vocab)


# \b pins the assignee to a token start (an unpinned word run
# re-scans every suffix of a long hostile word — quadratic); the
# call-argument and subscript interiors are bounded — 500 chars
# sits far above real expressions, while unbounded interiors
# re-scan a hostile line from every planted opener.
_GO_READ_RE = re.compile(
    r"\b(\w+)\s*(?::=|=)\s*"
    r"(?:\w+\.(\w+)(?:\s*\(.{0,500}\))?|\w+\[.{1,500}\])"
)

_GO_MULTI_RETURN_RE = re.compile(
    r"\b(\w+)\s*,\s*\w+\s*(?::=|=)\s*\w+\.(\w+)\s*\("
)


def _check_early_release_go(lines: list[str]) -> EarlyReleaseResult:
    """Go-specific early lock release detection."""
    # \b pins the receiver to a token start (unpinned word runs
    # re-scan every suffix of a long hostile word — quadratic).
    lock_re = re.compile(r"\b(\w+)\.(RLock|Lock)\s*\(\s*\)")
    unlock_re_tpl = r"{name}\.(?:RUnlock|Unlock)\s*\(\s*\)"
    defer_re = re.compile(r"defer\s+(\w+)\.(RUnlock|Unlock)\s*\(\s*\)")

    func_end = len(lines)
    brace_depth = 0
    in_func = False
    for j, ln in enumerate(lines):
        if "func " in ln and "{" in ln:
            in_func = True
            brace_depth = 0
        if in_func:
            brace_depth += ln.count("{") - ln.count("}")
            if brace_depth <= 0 and j > 0:
                func_end = j

    for i, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith("//"):
            continue

        lm = lock_re.search(line)
        if not lm:
            continue

        lock_name = lm.group(1)
        lock_type = lm.group(2)
        unlock_re = re.compile(unlock_re_tpl.format(name=re.escape(lock_name)))

        has_defer = defer_re.search(line) or any(
            defer_re.search(lines[j])
            for j in range(max(0, i - 1), min(len(lines), i + 3))
        )

        unlock_line = _find_scope_unlock(lines, i, unlock_re, search_limit=50)

        if has_defer and unlock_line is None:
            unlock_line = func_end

        if unlock_line is None:
            continue

        reads_under_lock: list[tuple[int, str]] = []
        for j in range(i + 1, unlock_line):
            for rx in (_GO_MULTI_RETURN_RE, _GO_READ_RE):
                fm = rx.search(lines[j])
                if fm:
                    reads_under_lock.append((j, fm.group(1)))
                    break

        if not reads_under_lock:
            continue

        search_end = min(len(lines), unlock_line + 30)
        for read_line, var_name in reads_under_lock:
            var_use_re = re.compile(r"\b" + re.escape(var_name) + r"\b")
            for k in range(unlock_line + 1, search_end):
                if var_use_re.search(lines[k]):
                    return EarlyReleaseResult(
                        early_release_found=True,
                        lock_type=f"{lock_name}.{lock_type}",
                        acquire_line=i + 1,
                        release_line=unlock_line + 1,
                        use_line=k + 1,
                        variable=var_name,
                        reasoning=(
                            f"'{var_name}' read at line {read_line + 1} under "
                            f"{lock_name}.{lock_type} (line {i + 1}), lock "
                            f"released at line {unlock_line + 1}, value used "
                            f"at line {k + 1} — race window"
                        ),
                    )

    return EarlyReleaseResult(
        reasoning="no early lock release patterns found",
    )


@functools.lru_cache(maxsize=8)
def _release_only_unlock_patterns(
    lock_pairs: frozenset,
    lock_releases: frozenset,
) -> tuple[re.Pattern[str], tuple[tuple[str, re.Pattern[str]], ...]]:
    """Precompiled unlock scanners for the release-only heuristic.

    The unlock vocabulary is loop-invariant across a function's lines
    (and across functions sharing one vocabulary), so the name list,
    its sort and every pattern compile are hoisted here instead of
    being rebuilt per source line. ``combined`` is a single
    alternation used as a per-line pre-filter; ``ordered`` keeps the
    seed-then-sorted-vocab name order so the first-matching-NAME
    attribution (list order, not leftmost-in-line) is unchanged.

    maxsize=8: one entry serves the empty default vocabulary and one
    the run's learned vocabulary; a little headroom covers merged /
    per-target variants without letting abandoned vocabularies pin
    compiled patterns forever. Larger would only cache vocabularies no
    live caller still holds; smaller (1) would thrash when default and
    learned vocabularies interleave.
    """
    seed_unlocks = [u for _, u in _LOCK_PAIRS]
    vocab_unlocks = sorted(
        {r for _, r in lock_pairs} | lock_releases,
    )
    suffix = r"(?:_irq(?:restore)?|_bh)?\s*\("
    ordered = tuple(
        (name, re.compile(r"\b" + re.escape(name) + suffix))
        for name in seed_unlocks + vocab_unlocks
    )
    combined = re.compile(
        r"\b(?:"
        + "|".join(re.escape(name) for name, _ in ordered)
        + r")" + suffix,
    )
    return combined, ordered


def _check_early_release_c(
    lines: list[str],
    vocab: DomainVocabulary = _EMPTY_VOCAB,
) -> EarlyReleaseResult:
    """C-specific early lock release detection (RCU/spinlock/mutex)."""
    # \b pins each scan to a token start: an unpinned leading word
    # run re-scans every suffix of a long hostile word — quadratic.
    # Direct struct field read: var = ptr->field  /  var = obj.field
    field_read_re = re.compile(
        r"\b(\w+)\s*=\s*(?:(\w+)->(\w+)|(\w+)\.(\w+))"
    )
    # Macro-wrapped field read: var = MACRO(ptr->field) or MACRO(&ptr->field)
    # Covers rcu_dereference*, READ_ONCE, smp_load_acquire, atomic*_read, etc.
    # The scan is per line, so the argument interior excludes
    # newlines, and both windows are bounded — a real macro read
    # keeps '->' within tens of chars of the '(' — while unbounded
    # interiors re-scan a hostile line from every planted opener,
    # worse than quadratic. The pre-arrow window also excludes '='
    # (an assignment inside the macro argument is not the
    # field-read idiom), which keeps every scan attempt local.
    macro_read_re = re.compile(
        r"\b(\w+)\s*=\s*\w+\s*\([^)\n=]{0,256}->[^)\n]{0,64}\)"
    )
    # Function-call assignment: var = func(args)
    func_assign_re = re.compile(r"\b(\w+)\s*=\s*\w+\s*\(")
    # Output parameter: func(&var)
    out_param_re = re.compile(r"\b\w+\s*\(\s*&(\w+)\s*[,)]")

    acquires = _extract_lock_acquires(lines, vocab)
    if not acquires:
        # Release-only heuristic: if unlock calls exist but no acquires,
        # the caller holds the lock. Treat function entry as implicit hold.
        release_only: list[tuple[int, str, str]] = []
        combined_unlock_pat, ordered_unlock_pats = (
            _release_only_unlock_patterns(
                vocab.lock_pairs, vocab.lock_releases,
            )
        )
        for _i, line in enumerate(lines):
            stripped = line.lstrip()
            if stripped.startswith(("//", "/*")):
                continue
            if not combined_unlock_pat.search(line):
                continue
            # The alternation above only says "some unlock name is on
            # this line"; attribution still takes the FIRST name in
            # seed-then-vocab order that matches (not the leftmost
            # match in the line), as the per-name loop always did.
            for unlock_name, unlock_pat in ordered_unlock_pats:
                if unlock_pat.search(line):
                    release_only.append((0, "caller_held", unlock_name))
                    break
        if not release_only:
            return EarlyReleaseResult(
                applicable=False,
                reasoning="no lock acquires found",
            )
        acquires = release_only  # type: ignore[assignment]

    for acq_line, lock_func, unlock_name, *_ in acquires:
        unlock_re = re.compile(
            r"\b" + re.escape(unlock_name) + r"(?:_irq(?:restore)?|_bh)?\s*\("
        )
        unlock_line = _find_scope_unlock(lines, acq_line, unlock_re)

        if unlock_line is None:
            continue

        reads_under_lock: list[tuple[int, str]] = []

        for j in range(acq_line + 1, unlock_line):
            stripped = lines[j].lstrip()
            if stripped.startswith(("//", "/*")):
                continue
            fm = field_read_re.search(lines[j])
            if fm:
                var_name = fm.group(1)
                reads_under_lock.append((j, var_name))
                continue
            fm = macro_read_re.search(lines[j])
            if fm:
                reads_under_lock.append((j, fm.group(1)))
                continue
            fm = func_assign_re.search(lines[j])
            if fm:
                reads_under_lock.append((j, fm.group(1)))
                continue
            fm = out_param_re.search(lines[j])
            if fm:
                reads_under_lock.append((j, fm.group(1)))

        if not reads_under_lock:
            continue

        # Only flag when the variable is dereferenced as a pointer
        # after unlock. Scalar copies (int, port, uid) used by
        # value are safe — the copy is local.
        for read_line, var_name in reads_under_lock:
            var_deref_re = re.compile(
                r"\b" + re.escape(var_name) + r"\s*->"
                r"|&\s*" + re.escape(var_name) + r"\s*->"
                r"|\*\s*" + re.escape(var_name) + r"\b"
            )
            for k in range(unlock_line + 1, min(len(lines), unlock_line + 30)):
                stripped = lines[k].lstrip()
                if stripped.startswith(("//", "/*")):
                    continue
                if var_deref_re.search(lines[k]):
                    return EarlyReleaseResult(
                        early_release_found=True,
                        lock_type=lock_func,
                        acquire_line=acq_line + 1,
                        release_line=unlock_line + 1,
                        use_line=k + 1,
                        variable=var_name,
                        reasoning=(
                            f"'{var_name}' read at line {read_line + 1} "
                            f"under {lock_func} (line {acq_line + 1}), "
                            f"lock released at line {unlock_line + 1}, "
                            f"pointer dereferenced at line {k + 1} — "
                            f"race window"
                        ),
                    )

        # Decision variables: scalars assigned from a function call
        # under the lock, then used in a branch after unlock.
        # \b pins the assignee to a token start (see field_read_re).
        func_assigned_re = re.compile(r"\b(\w+)\s*=\s*\w+\s*\(")
        for read_line, var_name in reads_under_lock:
            assign_line_str = lines[read_line]
            if not func_assigned_re.search(assign_line_str):
                continue
            branch_re = re.compile(
                r"\bif\s*\(\s*!?" + re.escape(var_name) + r"\s*[)&|!=<>]"
            )
            for k in range(unlock_line + 1, min(len(lines), unlock_line + 20)):
                stripped = lines[k].lstrip()
                if stripped.startswith(("//", "/*")):
                    continue
                if branch_re.search(lines[k]):
                    has_side_effect = False
                    for eff in range(k + 1, min(len(lines), k + 5)):
                        eff_s = lines[eff].strip()
                        if _SMT_CALL_SHAPE_RE.search(eff_s) or "return" in eff_s:
                            has_side_effect = True
                            break
                    if has_side_effect:
                        return EarlyReleaseResult(
                            early_release_found=True,
                            lock_type=lock_func,
                            acquire_line=acq_line + 1,
                            release_line=unlock_line + 1,
                            use_line=k + 1,
                            variable=var_name,
                            reasoning=(
                                f"'{var_name}' computed at line "
                                f"{read_line + 1} under {lock_func} "
                                f"(line {acq_line + 1}), lock released "
                                f"at line {unlock_line + 1}, stale "
                                f"value gates branch at line {k + 1}"
                            ),
                        )

    return EarlyReleaseResult(
        reasoning="no early lock release patterns found",
    )


# ---------------------------------------------------------------------------
# Lock-domain mismatch (check-lock-domain)
# ---------------------------------------------------------------------------


@dataclass
class LockDomainResult:
    """Result of checking for cross-lock-domain field access."""

    #: False when the detector's prerequisites were absent (no auth
    #: checks / lock acquires / allocations / ... in the source) — the
    #: model did not APPLY, which is not a refutation.  Consumers must
    #: map inapplicable negatives to inconclusive, never to refuted.
    applicable: bool = True
    mismatch_found: bool = False
    field: str = ""
    lock1: str = ""
    lock1_line: int = 0
    lock2: str = ""
    lock2_line: int = 0
    access1_line: int = 0
    access2_line: int = 0
    reasoning: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "mismatch_found": self.mismatch_found,
            "reasoning": self.reasoning,
        }
        if not self.applicable:
            d["applicable"] = False
        if str.__len__(self.field):
            d["field"] = self.field
        if str.__len__(self.lock1):
            d["lock1"] = self.lock1
            d["lock1_line"] = self.lock1_line
        if str.__len__(self.lock2):
            d["lock2"] = self.lock2
            d["lock2_line"] = self.lock2_line
        if int.__bool__(self.access1_line):
            d["access1_line"] = self.access1_line
        if int.__bool__(self.access2_line):
            d["access2_line"] = self.access2_line
        return d


def check_lock_domain(
    source: str,
    vocab: DomainVocabulary = _EMPTY_VOCAB,
) -> LockDomainResult:
    """Detect struct field accesses under different locks (TOCTOU).

    Scans for struct field reads/writes (via -> or .) and tracks which
    lock scope protects each access. When the same field is accessed
    under two different lock names, flags a potential TOCTOU.

    Supports C (spin_lock/mutex/rcu) and Go (sync.Mutex/RWMutex).
    """
    from .safety_contract import assert_boost_only
    assert_boost_only("condition_smt")
    lines = source.split("\n")  # line-model: callers deliver \n-model text (universal-newline reads / split_lines span joins)
    is_go = any(
        "func " in ln or "package " in ln or ".Lock()" in ln
        for ln in lines[:30]
    )

    if is_go:
        return _check_lock_domain_go(lines)
    return _check_lock_domain_c(lines, vocab)


def _check_lock_domain_go(lines: list[str]) -> LockDomainResult:
    """Go-specific lock-domain mismatch detection."""
    # \b pins receiver/field scans to token starts (unpinned word
    # runs re-scan every suffix of a long hostile word — quadratic).
    lock_re = re.compile(r"\b(\w+)\.(RLock|Lock)\s*\(\s*\)")
    unlock_re_tpl = r"{name}\.(?:RUnlock|Unlock)\s*\(\s*\)"
    field_re = re.compile(r"\b(\w+)\.(\w+)")

    lock_scopes: list[tuple[int, int, str]] = []

    i = 0
    while i < len(lines):
        lm = lock_re.search(lines[i])
        if lm:
            lock_name = lm.group(1)
            lock_type = f"{lock_name}.{lm.group(2)}"
            unlock_re = re.compile(
                unlock_re_tpl.format(name=re.escape(lock_name))
            )
            for j in range(i + 1, min(len(lines), i + 80)):
                if unlock_re.search(lines[j]):
                    lock_scopes.append((i, j, lock_type))
                    break
        i += 1

    if len(lock_scopes) < 2:
        return LockDomainResult(
            applicable=False,
            reasoning="fewer than 2 lock scopes found",
        )

    field_accesses: dict[str, list[tuple[int, str]]] = {}
    for scope_start, scope_end, lock_type in lock_scopes:
        for j in range(scope_start + 1, scope_end):
            for fm in field_re.finditer(lines[j]):
                obj, fld = fm.group(1), fm.group(2)
                if obj in ("sync", "fmt", "log", "os", "io"):
                    continue
                key = f"{obj}.{fld}"
                field_accesses.setdefault(key, []).append((j, lock_type))

    for field_key, accesses in field_accesses.items():
        locks_seen: dict[str, int] = {}
        for line_no, lock_type in accesses:
            if lock_type not in locks_seen:
                locks_seen[lock_type] = line_no
        if len(locks_seen) >= 2:
            items = list(locks_seen.items())
            return LockDomainResult(
                mismatch_found=True,
                field=field_key,
                lock1=items[0][0],
                lock1_line=items[0][1] + 1,
                lock2=items[1][0],
                lock2_line=items[1][1] + 1,
                access1_line=items[0][1] + 1,
                access2_line=items[1][1] + 1,
                reasoning=(
                    f"'{field_key}' accessed under {items[0][0]} "
                    f"(line {items[0][1] + 1}) and {items[1][0]} "
                    f"(line {items[1][1] + 1}) — cross-lock-domain TOCTOU"
                ),
            )

    return LockDomainResult(reasoning="no cross-lock-domain accesses found")


# SEED SET — generic POSIX credential concepts. The kernel
# task_struct/cred field bulk (cap_effective, dumpable, seccomp, ...)
# lives in the linux_kernel vocab pack; project fields arrive via
# DomainVocabulary.security_fields (domain-model security_fields /
# security_attributes / sensitive_fields keys). Do not grow this list —
# teach the study loop / pack instead.
_SECURITY_FIELDS = frozenset({
    "uid", "euid", "gid", "egid",
})


def _check_correlated_field_access(
    lines: list[str],
    lock_scopes: list[tuple[int, int, str, str]],
    vocab: DomainVocabulary = _EMPTY_VOCAB,
) -> LockDomainResult | None:
    """Detect security-relevant fields read under different locks.

    Fires when two or more security-relevant fields are each accessed
    under a different lock type — even when no single field appears
    under two locks. The concern is atomicity: reading cred under
    rcu_read_lock and mm under task_lock means the two reads are not
    atomic with respect to setuid().
    """
    if not lock_scopes:
        return None

    sec_fields = _SECURITY_FIELDS | vocab.security_fields
    if not sec_fields:
        return None

    # \b pins the base to a token start (unpinned word runs re-scan
    # every suffix of a long hostile word — quadratic).
    field_re = re.compile(r"\b(\w+)->(\w+)")
    security_accesses: dict[str, list[tuple[int, str]]] = {}

    for scope_start, scope_end, lock_func, _ in lock_scopes:
        for j in range(scope_start + 1, scope_end):
            stripped = lines[j].lstrip()
            if stripped.startswith(("//", "/*")):
                continue
            for fm in field_re.finditer(lines[j]):
                fld = fm.group(2)
                if fld in sec_fields:
                    security_accesses.setdefault(fld, []).append(
                        (j, lock_func)
                    )

    if len(security_accesses) < 2:
        return None

    by_lock: dict[str, list[tuple[str, int]]] = {}
    for fld, accesses in security_accesses.items():
        for line_no, lock_func in accesses:
            by_lock.setdefault(lock_func, []).append((fld, line_no))

    if len(by_lock) < 2:
        return None

    lock_items = list(by_lock.items())
    lock1, fields1 = lock_items[0]
    lock2, fields2 = lock_items[1]
    f1, l1 = fields1[0]
    f2, l2 = fields2[0]

    return LockDomainResult(
        mismatch_found=True,
        field=f"{f1} + {f2}",
        lock1=lock1,
        lock1_line=l1 + 1,
        lock2=lock2,
        lock2_line=l2 + 1,
        access1_line=l1 + 1,
        access2_line=l2 + 1,
        reasoning=(
            f"security-relevant fields '{f1}' and '{f2}' read "
            f"under different locks ({lock1} and {lock2}) — "
            f"TOCTOU: concurrent modification between reads"
        ),
    )


def _check_lock_domain_c(
    lines: list[str],
    vocab: DomainVocabulary = _EMPTY_VOCAB,
) -> LockDomainResult:
    """C-specific lock-domain mismatch detection."""
    field_re = re.compile(r"\b(\w+)->(\w+)")

    acquires = _extract_lock_acquires(lines, vocab)

    lock_scopes: list[tuple[int, int, str, str]] = []
    for acq_line, lock_func, unlock_name, *_ in acquires:
        unlock_re = re.compile(
            r"\b" + re.escape(unlock_name) + r"(?:_irq(?:restore)?|_bh)?\s*\("
        )
        for j in range(acq_line + 1, min(len(lines), acq_line + 100)):
            if unlock_re.search(lines[j]):
                lock_scopes.append((acq_line, j, lock_func, unlock_name))
                break

    # Barrier-inside-lock: smp_load_acquire/READ_ONCE/atomic_read under
    # a lock implies writers that bypass it (cross-function domain).
    _barrier_re = re.compile(
        r"\b(smp_load_acquire|atomic_read"
        r"|atomic_long_read|smp_store_release)\s*\("
    )
    if not lock_scopes:
        return LockDomainResult(
            applicable=False,
            reasoning="no lock scopes found",
        )

    if lock_scopes:
        for scope_start, scope_end, lock_func, _ in lock_scopes:
            for j in range(scope_start + 1, scope_end):
                bm = _barrier_re.search(lines[j])
                if not bm:
                    continue
                fm = field_re.search(lines[j])
                if fm:
                    fld = f"{fm.group(1)}->{fm.group(2)}"
                    return LockDomainResult(
                        mismatch_found=True,
                        field=fld,
                        lock1=lock_func,
                        lock1_line=scope_start + 1,
                        lock2=bm.group(1),
                        lock2_line=j + 1,
                        access1_line=scope_start + 1,
                        access2_line=j + 1,
                        reasoning=(
                            f"'{fld}' read via {bm.group(1)} at "
                            f"line {j + 1} inside {lock_func} scope — "
                            f"barrier is redundant under exclusive lock, "
                            f"implies cross-function unlocked writers"
                        ),
                    )

    correlated = _check_correlated_field_access(lines, lock_scopes, vocab)
    if correlated is not None:
        return correlated

    if len(lock_scopes) < 2:
        return LockDomainResult(
            reasoning="fewer than 2 complete lock scopes found",
        )

    field_accesses: dict[str, list[tuple[int, str]]] = {}
    for scope_start, scope_end, lock_func, _ in lock_scopes:
        for j in range(scope_start + 1, scope_end):
            stripped = lines[j].lstrip()
            if stripped.startswith(("//", "/*")):
                continue
            for fm in field_re.finditer(lines[j]):
                key = f"{fm.group(1)}->{fm.group(2)}"
                field_accesses.setdefault(key, []).append((j, lock_func))

    for field_key, accesses in field_accesses.items():
        locks_seen: dict[str, int] = {}
        for line_no, lock_func in accesses:
            if lock_func not in locks_seen:
                locks_seen[lock_func] = line_no
        if len(locks_seen) >= 2:
            items = list(locks_seen.items())
            a1_line = items[0][1]
            a2_line = items[1][1]
            # Nested locking: if both accesses fall within a single
            # enclosing lock scope, the outer lock protects both.
            if any(
                s <= a1_line <= e and s <= a2_line <= e
                for s, e, _, _ in lock_scopes
            ):
                continue
            return LockDomainResult(
                mismatch_found=True,
                field=field_key,
                lock1=items[0][0],
                lock1_line=a1_line + 1,
                lock2=items[1][0],
                lock2_line=items[1][1] + 1,
                access1_line=a1_line + 1,
                access2_line=items[1][1] + 1,
                reasoning=(
                    f"'{field_key}' accessed under {items[0][0]} "
                    f"(line {a1_line + 1}) and {items[1][0]} "
                    f"(line {items[1][1] + 1}) — different locks "
                    f"protect the same field"
                ),
            )

    return LockDomainResult(reasoning="no cross-lock-domain accesses found")


# ---------------------------------------------------------------------------
# TOCTOU (check-then-act) detector
# ---------------------------------------------------------------------------

@dataclass
class TocTouResult:
    """Result of TOCTOU pattern detection."""

    #: False when the detector's prerequisites were absent (no auth
    #: checks / lock acquires / allocations / ... in the source) — the
    #: model did not APPLY, which is not a refutation.  Consumers must
    #: map inapplicable negatives to inconclusive, never to refuted.
    applicable: bool = True
    toctou_found: bool = False
    check_call: str = ""
    check_line: int = 0
    use_call: str = ""
    use_line: int = 0
    variable: str = ""
    reasoning: str = ""
    #: True only when the check-to-use flow was positively verified on
    #: the statement CFG (C sources with a file path). Lexical-only
    #: findings leave it False.
    ordering_verified: bool = False

    def to_dict(self) -> dict:
        d = {
            "toctou_found": self.toctou_found,
            "check_call": self.check_call,
            "check_line": self.check_line,
            "use_call": self.use_call,
            "use_line": self.use_line,
            "variable": self.variable,
            "reasoning": self.reasoning,
        }
        if not self.applicable:
            d["applicable"] = False
        if self.ordering_verified:
            d["ordering_verified"] = True
        return d


_TOCTOU_C_CHECKS = re.compile(
    r"\b(access|stat|lstat|fstatat|faccessat"
    r"|__xstat|__lxstat|__fxstatat"
    r"|PathFileExistsA|GetFileAttributesA"
    r")\s*\(",
)

_TOCTOU_C_USES = re.compile(
    r"\b(open|fopen|creat|chmod|chown|lchown|fchmodat|fchownat"
    r"|unlink|remove|rename|link|symlink|mkdir|rmdir"
    r"|truncate|execve|execvp|execlp"
    r"|CreateFileA|DeleteFileA|MoveFileA"
    r")\s*\(",
)

_TOCTOU_C_DOUBLE_FETCH = re.compile(
    r"\b(copy_from_user|get_user|__get_user"
    r"|copy_from_iter|copyin)\s*\(",
)

_TOCTOU_GO_CHECKS = re.compile(
    r"\b(os\.Stat|os\.Lstat|os\.IsExist|os\.IsNotExist"
    r"|filepath\.Exists|os\.Access)\s*\(",
)

_TOCTOU_GO_USES = re.compile(
    r"\b(os\.Open|os\.OpenFile|os\.Create|os\.Remove"
    r"|os\.RemoveAll|os\.Rename|os\.Mkdir|os\.MkdirAll"
    r"|os\.Chmod|os\.Chown|os\.Link|os\.Symlink"
    r"|ioutil\.ReadFile|ioutil\.WriteFile)\s*\(",
)

# Bounded Path() argument windows: a real path expression sits far
# below 500 chars, while an unbounded interior re-scans a hostile
# line from every planted ``Path(`` — quadratic.
_TOCTOU_PY_CHECKS = re.compile(
    r"\b(os\.path\.exists|os\.path\.isfile|os\.path\.isdir"
    r"|os\.access|os\.stat|os\.lstat|Path\([^)]{0,500}\)\.exists\(\)"
    r"|Path\([^)]{0,500}\)\.is_file\(\)|Path\([^)]{0,500}\)\.is_dir\(\))"
    r"\s*[\(.]?",
)

_TOCTOU_PY_USES = re.compile(
    r"\b(open|os\.open|os\.remove|os\.unlink|os\.rename"
    r"|os\.chmod|os\.chown|os\.mkdir|os\.makedirs"
    r"|shutil\.rmtree|shutil\.move"
    r"|Path\([^)]{0,500}\)\.open\(\)|Path\([^)]{0,500}\)\.unlink\(\))"
    r"\s*\(",
)


def _extract_path_arg(line: str, call_match: re.Match) -> str:
    """Extract the first argument (path variable) from a function call."""
    rest = line[call_match.end() - 1:]
    depth = 0
    arg_start = -1
    for i, ch in enumerate(rest):
        if ch == "(":
            depth += 1
            if depth == 1:
                arg_start = i + 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and arg_start >= 0:
                return rest[arg_start:i].split(",")[0].strip().strip('"\'')
        elif ch == "," and depth == 1 and arg_start >= 0:
            return rest[arg_start:i].strip().strip('"\'')
    return ""


#: Candidate pairs ordered on the CFG per source before falling back to
#: the lexical verdict (the pre-refinement behavior) for the remainder.
_TOCTOU_REFINE_CAP = 128


def _toctou_args_related(check_arg: str, use_arg: str) -> bool:
    """Same path expression, or identifier-boundary composition.

    Bare containment paired ``access(p, ...)`` with ``open(path, ...)``
    — different variables. Containment counts only when the shorter
    expression appears at identifier boundaries in the longer one
    (``dir`` inside ``dir + name`` yes, ``p`` inside ``path`` no).
    """
    if check_arg == use_arg:
        return True
    shorter, longer = sorted((check_arg, use_arg), key=len)
    if not shorter:
        return False
    for m in re.finditer(re.escape(shorter), longer):
        before = longer[m.start() - 1] if m.start() else ""
        after = longer[m.end()] if m.end() < len(longer) else ""
        if (before.isalnum() or before == "_"
                or after.isalnum() or after == "_"):
            continue
        return True
    return False


def _toctou_negative(pruned: int, discharged: int) -> TocTouResult:
    """Negative lane outcome honest about why candidates were removed."""
    if discharged:
        return TocTouResult(
            applicable=False,
            reasoning=(
                f"{discharged} check-then-use candidate(s) carry an atomic "
                "use idiom — race mitigated on its primary vector, not "
                "shown absent"
            ),
        )
    if pruned:
        return TocTouResult(
            reasoning=(
                f"{pruned} lexical candidate pair(s) pruned on the "
                "control-flow graph (no ordered check-to-use flow)"
            ),
        )
    return TocTouResult(reasoning="no TOCTOU pattern found")


def _check_toctou_pairs(
    lines: list,
    check_re: re.Pattern,
    use_re: re.Pattern,
    refiner=None,
) -> TocTouResult:
    """Scan for check-then-act pairs on the same path variable."""
    checks: list[tuple[int, str, str]] = []
    for i, line in enumerate(lines):
        m = check_re.search(line)
        if m:
            path_arg = _extract_path_arg(line, m)
            if path_arg:
                checks.append((i, m.group(1), path_arg))

    pruned = discharged = attempts = 0
    for i, line in enumerate(lines):
        m = use_re.search(line)
        if m:
            use_arg = _extract_path_arg(line, m)
            if not use_arg:
                continue
            for check_line, check_call, check_arg in checks:
                if i <= check_line:
                    continue
                if not _toctou_args_related(check_arg, use_arg):
                    continue
                verified = False
                reasoning = (
                    f"'{check_call}' checks '{check_arg}' at line "
                    f"{check_line + 1}, then '{m.group(1)}' uses it "
                    f"at line {i + 1} — filesystem state can change "
                    f"between check and use"
                )
                if refiner is not None and attempts < _TOCTOU_REFINE_CAP:
                    attempts += 1
                    verdict = refiner.refine(
                        check_call, check_line + 1,
                        m.group(1), i + 1, check_arg,
                    )
                    if verdict.status == "pruned":
                        pruned += 1
                        continue
                    if verdict.status == "discharged":
                        discharged += 1
                        continue
                    if verdict.verified:
                        verified = True
                        reasoning += f"; {verdict.reason}"
                return TocTouResult(
                    toctou_found=True,
                    check_call=check_call,
                    check_line=check_line + 1,
                    use_call=m.group(1),
                    use_line=i + 1,
                    variable=check_arg,
                    reasoning=reasoning,
                    ordering_verified=verified,
                )

    return _toctou_negative(pruned, discharged)


def _extract_nth_arg(line: str, call_match: re.Match, n: int = 0) -> str:
    """Extract the nth comma-separated argument from a function call."""
    rest = line[call_match.end() - 1:]
    depth = 0
    arg_start = -1
    args: list[str] = []
    for i, ch in enumerate(rest):
        if ch == "(":
            depth += 1
            if depth == 1:
                arg_start = i + 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and arg_start >= 0:
                args.append(rest[arg_start:i].strip())
                break
        elif ch == "," and depth == 1 and arg_start >= 0:
            args.append(rest[arg_start:i].strip())
            arg_start = i + 1
    if n < len(args):
        return args[n].strip().strip('"\'')
    return ""


def _check_toctou_double_fetch(lines: list, refiner=None) -> TocTouResult:
    """Detect copy_from_user double-fetch: same user pointer copied twice."""
    fetches: dict[str, list[tuple[int, str]]] = {}
    for i, line in enumerate(lines):
        m = _TOCTOU_C_DOUBLE_FETCH.search(line)
        if m:
            src_arg = _extract_nth_arg(line, m, n=1)
            if src_arg:
                fetches.setdefault(src_arg, []).append((i, m.group(1)))

    pruned = discharged = attempts = 0
    for arg, locs in fetches.items():
        for first, second in zip(locs, locs[1:]):
            verified = False
            reasoning = (
                f"double fetch of user pointer '{arg}': first at line "
                f"{first[0] + 1}, second at line {second[0] + 1} — "
                f"user space can modify between fetches"
            )
            if refiner is not None and attempts < _TOCTOU_REFINE_CAP:
                attempts += 1
                verdict = refiner.refine(
                    first[1], first[0] + 1, second[1], second[0] + 1, arg,
                )
                if verdict.status == "pruned":
                    pruned += 1
                    continue
                if verdict.status == "discharged":
                    # Unreachable for copy-family uses today (atomic
                    # idioms are open/fopen-specific), but a future
                    # idiom must map to inconclusive exactly as in the
                    # pairs lane, never silently sustain the finding.
                    discharged += 1
                    continue
                if verdict.verified:
                    verified = True
                    reasoning += f"; {verdict.reason}"
            return TocTouResult(
                toctou_found=True,
                check_call=first[1],
                check_line=first[0] + 1,
                use_call=second[1],
                use_line=second[0] + 1,
                variable=arg,
                reasoning=reasoning,
                ordering_verified=verified,
            )

    if pruned or discharged:
        return _toctou_negative(pruned, discharged)
    return TocTouResult(reasoning="no double-fetch pattern found")


def check_toctou(source: str, *, file_path: str | None = None) -> TocTouResult:
    """Detect TOCTOU (check-then-act) filesystem races and double fetches.

    With a C/C++ *file_path*, every lexical candidate pair is re-ordered
    on the statement CFG (:mod:`core.audit.toctou_order`): provably
    unordered pairs are pruned, atomic use idioms discharge to
    inconclusive, and sustained findings say whether the flow was
    verified. The refinement only ever narrows the lexical verdict.
    """
    from .safety_contract import assert_boost_only
    assert_boost_only("condition_smt")
    if not source or not source.strip():
        return TocTouResult(applicable=False, reasoning="empty source")

    lines = source.splitlines()

    refiner = None
    if file_path is not None:
        from .condition_extraction import _language_for_file
        if _language_for_file(file_path) in ("c", "cpp"):
            try:
                from .toctou_order import ToctouRefiner
                refiner = ToctouRefiner(source)
            except Exception:
                logger.debug("TOCTOU refiner unavailable", exc_info=True)

    has_go = any(kw in source for kw in ("func ", "package ", "import ("))
    has_py = any(kw in source for kw in ("def ", "import os", "from pathlib"))

    if has_go:
        result = _check_toctou_pairs(lines, _TOCTOU_GO_CHECKS, _TOCTOU_GO_USES)
        if result.toctou_found:
            return result

    if has_py:
        result = _check_toctou_pairs(lines, _TOCTOU_PY_CHECKS, _TOCTOU_PY_USES)
        if result.toctou_found:
            return result

    pair_result = _check_toctou_pairs(
        lines, _TOCTOU_C_CHECKS, _TOCTOU_C_USES, refiner,
    )
    if pair_result.toctou_found:
        return pair_result

    fetch_result = _check_toctou_double_fetch(lines, refiner)
    if fetch_result.toctou_found:
        return fetch_result

    # Compose the negatives: a discharged candidate (mitigated, not
    # absent) outranks a prune note, which outranks a plain no-match.
    for result in (pair_result, fetch_result):
        if not result.applicable:
            return result
    for result in (pair_result, fetch_result):
        if "pruned" in result.reasoning:
            return result
    return TocTouResult(reasoning="no TOCTOU pattern found")


# ---------------------------------------------------------------------------
# Race-protection verification (inverse of check_lock_domain)
# ---------------------------------------------------------------------------

_ATOMIC_ACCESSOR_RE = re.compile(
    r"\b(?:atomic_read|atomic_set|atomic_inc|atomic_dec"
    r"|atomic_add|atomic_sub|atomic_cmpxchg|atomic_xchg"
    r"|atomic_long_read|atomic_long_set"
    r"|smp_load_acquire|smp_store_release"
    r"|READ_ONCE|WRITE_ONCE"
    r"|xchg|cmpxchg"
    r"|refcount_read|refcount_set|refcount_inc|refcount_dec"
    r"|kref_get|kref_put)\s*\(",
)

_RCU_ACCESSOR_RE = re.compile(
    r"\b(?:rcu_dereference|rcu_dereference_protected"
    r"|rcu_dereference_check|rcu_dereference_raw"
    r"|rcu_assign_pointer|RCU_INIT_POINTER)\s*\(",
)

_PER_CPU_RE = re.compile(
    r"\b(?:per_cpu|this_cpu_ptr|this_cpu_read|this_cpu_write"
    r"|__this_cpu_read|__this_cpu_write"
    r"|per_cpu_ptr|raw_cpu_ptr)\s*\(",
)


@dataclass
class RaceProtectionResult:
    """Result of checking whether accesses are race-protected."""

    protected: bool = False
    total_accesses: int = 0
    protected_accesses: int = 0
    unprotected_accesses: int = 0
    lock_scopes: int = 0
    reasoning: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "protected": self.protected,
            "total_accesses": self.total_accesses,
            "protected_accesses": self.protected_accesses,
            "unprotected_accesses": self.unprotected_accesses,
            "lock_scopes": self.lock_scopes,
            "reasoning": self.reasoning,
        }


def check_race_protection(
    source: str,
    vocab: DomainVocabulary | None = None,
) -> RaceProtectionResult:
    """Check whether shared-state accesses are protected by synchronisation.

    Scans for struct field dereferences (ptr->field) and checks whether
    each access is inside a lock scope, uses an atomic/RCU accessor,
    or is a per-CPU operation.  If ALL accesses are protected, returns
    protected=True — the function has no unprotected shared-state
    access and a race hypothesis can be mechanically refuted.

    Only operates on C code.  Returns protected=False (inconclusive)
    for non-C or when no field accesses are found.
    """
    from .safety_contract import assert_boost_only
    assert_boost_only("condition_smt")
    if not source or not source.strip():
        return RaceProtectionResult(reasoning="empty source")

    lines = source.split("\n")  # line-model: callers deliver \n-model text (universal-newline reads / split_lines span joins)

    # Non-C: bail
    if any(kw in source for kw in ("func ", "package ", "import (")):
        return RaceProtectionResult(reasoning="Go source, not applicable")
    if any(kw in source for kw in ("def ", "import os", "class ")):
        return RaceProtectionResult(reasoning="Python source, not applicable")

    field_re = re.compile(r"\b(\w+)->(\w+)")

    # Build lock scopes.  Each scope carries the lock OBJECT (first
    # argument of the acquire) so that multi-access protection claims
    # can require the SAME lock: holding a->lock here and b->lock
    # there does not serialise accesses to one shared field.
    if vocab is None:
        vocab = _EMPTY_VOCAB
    acquires = _extract_lock_acquires(lines, vocab)
    lock_scopes: list[tuple[int, int]] = []
    lock_scope_objects: list[tuple[int, int, str]] = []
    for acq_line, lock_func, unlock_name, lock_obj in acquires:
        if lock_func.startswith("rcu_read_lock"):
            # Handled by the RCU accessor rule, not as a lock scope.
            continue
        unlock_re = re.compile(
            r"\b" + re.escape(unlock_name) + r"(?:_irq(?:restore)?|_bh)?\s*\("
        )
        for j in range(acq_line + 1, min(len(lines), acq_line + 200)):
            if unlock_re.search(lines[j]):
                lock_scopes.append((acq_line, j))
                lock_scope_objects.append((acq_line, j, lock_obj))
                break

    # rcu_read_lock..rcu_read_unlock scopes
    rcu_scopes: list[tuple[int, int]] = []
    rcu_lock_re = re.compile(r"\brcu_read_lock\s*\(\s*\)")
    rcu_unlock_re = re.compile(r"\brcu_read_unlock\s*\(\s*\)")
    for i, line in enumerate(lines):
        if rcu_lock_re.search(line):
            for j in range(i + 1, min(len(lines), i + 200)):
                if rcu_unlock_re.search(lines[j]):
                    rcu_scopes.append((i, j))
                    break
    # RCU read-side sections are NOT generic lock scopes: a plain
    # p->field inside rcu_read_lock()..unlock() is only protected when
    # p came from rcu_dereference (handled by the accessor rule below).

    # preempt_disable / local_irq_save scopes (needed for per-CPU safety)
    preempt_scopes: list[tuple[int, int]] = []
    preempt_acq_re = re.compile(
        r"\b(preempt_disable|local_irq_save|local_irq_disable"
        r"|get_cpu|migrate_disable)\s*\(",
    )
    preempt_rel_re = re.compile(
        r"\b(preempt_enable|local_irq_restore|local_irq_enable"
        r"|put_cpu|migrate_enable)\s*\(",
    )
    for i, line in enumerate(lines):
        if preempt_acq_re.search(line):
            for j in range(i + 1, min(len(lines), i + 200)):
                if preempt_rel_re.search(lines[j]):
                    preempt_scopes.append((i, j))
                    break
    # Preempt-disable sections likewise only protect per-CPU accessors
    # (SMP peers still run) — they are not generic lock scopes.

    def _in_lock_scope(line_idx: int) -> bool:
        return any(start <= line_idx <= end for start, end in lock_scopes)

    def _covering_lock_objects(line_idx: int) -> set[str]:
        """Lock objects of the mutex/spinlock scopes covering a line.

        RCU / preempt scopes are excluded — they are separate
        protection kinds handled by their own accessor rules.
        """
        return {
            obj for start, end, obj in lock_scope_objects
            if start <= line_idx <= end
        }

    def _in_rcu_scope(line_idx: int) -> bool:
        return any(start <= line_idx <= end for start, end in rcu_scopes)

    def _in_preempt_scope(line_idx: int) -> bool:
        return any(start <= line_idx <= end for start, end in preempt_scopes)

    def _call_arg_spans(line: str, call_re: re.Pattern) -> list[tuple[int, int]]:
        """(start, end) spans of the argument lists of *call_re* calls
        on *line* — used to bind accessor protection to the accessed
        expression itself instead of to anything on the same line."""
        spans: list[tuple[int, int]] = []
        for m in call_re.finditer(line):
            depth = 0
            for k in range(m.end() - 1, len(line)):
                if line[k] == "(":
                    depth += 1
                elif line[k] == ")":
                    depth -= 1
                    if depth == 0:
                        spans.append((m.end() - 1, k + 1))
                        break
            else:
                spans.append((m.end() - 1, len(line)))
        return spans

    # Variables bound from rcu_dereference*() — only THEIR
    # dereferences are RCU-protected inside an RCU read-side section.
    rcu_deref_vars: set[str] = set()
    # \b pins the assignee to a token start (unpinned word runs
    # re-scan every suffix of a long hostile word — quadratic).
    rcu_bind_re = re.compile(
        r"\b(\w+)\s*=\s*rcu_dereference(?:_protected|_check|_raw)?\s*\(",
    )
    for line in lines:
        m = rcu_bind_re.search(line)
        if m:
            rcu_deref_vars.add(m.group(1))

    # Init dereferences of function parameters before any lock.
    # Pattern: `type *var = param->field;` where param is a function arg.
    # Only when locks exist — without locks there is no safe pre-lock zone.
    init_lines: set[int] = set()
    if lock_scopes:
        param_names: set[str] = set()
        sig_re = re.compile(r"\b\w+\s*\*\s*(\w+)")
        for i, line in enumerate(lines):
            stripped = line.strip()
            if "{" in stripped:
                for m in sig_re.finditer(line):
                    param_names.add(m.group(1))
                break
        first_lock_line = min(s for s, _ in lock_scopes)
        init_deref_re = re.compile(
            r"^\s+(?:struct\s+\w+\s+\*|[\w]+\s+\*?)\w+\s*=\s*(\w+)->\w+"
        )
        for i in range(min(first_lock_line, len(lines))):
            m = init_deref_re.match(lines[i])
            if m and m.group(1) in param_names:
                init_lines.add(i)

    total = 0
    # (line_idx, base, field, protection kind) per access
    access_records: list[tuple[int, str, str, str]] = []
    # (base, field) -> covering-lock-object sets, one per lock-kind access
    expr_lock_objs: dict[tuple[str, str], list[set[str]]] = {}

    # Block-comment interiors are skipped by STATE, not by a leading-'*'
    # convention: a line starting with '*' outside a comment is real code
    # (a store through a dereferenced pointer, `*out = p->field;`).
    # Treating every leading-'*' line as a comment continuation hid such
    # accesses from the count and minted false protected=True verdicts —
    # the suppressing direction this checker must avoid (its verdict can
    # retire a shared-writer-race receipt). Comment spans are blanked
    # with spaces so regex match positions stay aligned with the raw line.
    in_block_comment = False
    for i, line in enumerate(lines):
        if in_block_comment:
            end = line.find("*/")
            if end == -1:
                continue
            line = " " * (end + 2) + line[end + 2:]
            in_block_comment = False
        opener = line.find("/*")
        while opener != -1:
            closer = line.find("*/", opener + 2)
            if closer == -1:
                line = line[:opener]
                in_block_comment = True
                break
            line = line[:opener] + " " * (closer + 2 - opener) + line[closer + 2:]
            opener = line.find("/*", closer + 2)
        stripped = line.lstrip()
        if stripped.startswith("//"):
            continue

        accesses = list(field_re.finditer(line))
        if not accesses:
            continue

        # Accessor protection binds to the accessed EXPRESSION, not to
        # the line: atomic_read(&a->cnt) on a line that also touches
        # b->data protects only a->cnt.
        atomic_spans = _call_arg_spans(line, _ATOMIC_ACCESSOR_RE)
        in_rcu = _in_rcu_scope(i)
        rcu_spans = _call_arg_spans(line, _RCU_ACCESSOR_RE) if in_rcu else []
        percpu_spans = (
            _call_arg_spans(line, _PER_CPU_RE)
            if _in_preempt_scope(i) else []
        )

        for fm in accesses:
            total += 1
            base, fieldname = fm.group(1), fm.group(2)
            pos = fm.start()
            kind = ""
            if i in init_lines:
                kind = "init"
            elif any(s <= pos < e for s, e in atomic_spans):
                kind = "atomic"
            elif in_rcu and (
                base in rcu_deref_vars
                or any(s <= pos < e for s, e in rcu_spans)
            ):
                # RCU read-side sections only protect pointers obtained
                # via rcu_dereference — a plain p->field inside
                # rcu_read_lock()..unlock() is not thereby serialised.
                kind = "rcu"
            elif any(s <= pos < e for s, e in percpu_spans):
                kind = "percpu"
            elif _in_lock_scope(i):
                kind = "lock"
                expr_lock_objs.setdefault((base, fieldname), []).append(
                    _covering_lock_objects(i),
                )
            access_records.append((i, base, fieldname, kind))

    # Same-lock-object rule: when the SAME expression is accessed in
    # multiple lock scopes, the protection claim needs one common,
    # identifiable lock object across all of them.  Different (or
    # unparseable) lock objects do not serialise the accesses.
    inconsistent_exprs: set[tuple[str, str]] = set()
    for expr, cover_sets in expr_lock_objs.items():
        if len(cover_sets) < 2:
            continue
        named_sets = [{o for o in s if o} for s in cover_sets]
        common = set.intersection(*named_sets) if named_sets else set()
        if not common:
            inconsistent_exprs.add(expr)

    protected = 0
    unprotected_lines: list[int] = []
    for i, base, fieldname, kind in access_records:
        if kind == "lock" and (base, fieldname) in inconsistent_exprs:
            kind = ""
        if kind:
            protected += 1
        else:
            unprotected_lines.append(i + 1)

    unprotected_count = total - protected

    if total == 0:
        return RaceProtectionResult(
            lock_scopes=len(lock_scopes),
            reasoning="no struct field dereferences found",
        )

    if unprotected_count == 0:
        return RaceProtectionResult(
            protected=True,
            total_accesses=total,
            protected_accesses=protected,
            unprotected_accesses=0,
            lock_scopes=len(lock_scopes),
            reasoning=(
                f"all {total} field accesses in this function are "
                f"inside lock scopes or use atomic/RCU/per-CPU "
                f"accessors (lexical heuristic: lock identity and "
                f"accessor binding checked textually within this "
                f"function only — cross-function access sites and "
                f"aliasing are not analysed)"
            ),
        )

    return RaceProtectionResult(
        protected=False,
        total_accesses=total,
        protected_accesses=protected,
        unprotected_accesses=unprotected_count,
        lock_scopes=len(lock_scopes),
        reasoning=(
            f"{unprotected_count}/{total} field accesses at "
            f"lines {unprotected_lines[:5]} are outside lock scopes "
            f"and don't use atomic/RCU accessors"
        ),
    )


# ---------------------------------------------------------------------------
# Hypothesis disproof
# ---------------------------------------------------------------------------

@dataclass
class HypothesisDisproofResult:
    """Result of attempting to mechanically disprove a hypothesis."""

    hypothesis_class: str = ""
    disproved: bool | None = None
    reasoning: str = ""
    witness: dict[str, Any] | None = None
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "hypothesis_class": self.hypothesis_class,
            "reasoning": self.reasoning,
        }
        if self.disproved is not None:
            d["disproved"] = self.disproved
        if self.witness is not None and dict.__len__(self.witness):
            d["witness"] = dict(dict.items(self.witness))
        if str.__len__(self.error):
            d["error"] = self.error
        return d


def disprove_integer_overflow(
    hypothesis: str,
    source_context: str,
    var_types: dict[str, str] | None = None,
    *,
    file_path: str = "",
    function_name: str | None = None,
    integer_abi=None,
) -> HypothesisDisproofResult:
    """Run the complete source-bound overflow disproof in a confined worker.

    Source parsing, prefix definedness and every native solver query stay in the
    worker. Invalid, missing or stale replies cannot authorize a disproof.
    Isolation refusals retain the shared child runner's fail-closed policy.
    """
    from .safety_contract import assert_boost_only
    assert_boost_only("condition_smt")
    from .overflow_disproof import run_disproof
    return run_disproof(hypothesis, source_context, var_types, file_path=file_path,
                        function_name=function_name, integer_abi=integer_abi)
