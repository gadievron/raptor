"""Structured rejection reasons for SMT encoder parsers.

When a domain encoder (``smt_path_validator``, ``smt_onegadget``) can't
turn a constraint string into a Z3 expression, the failure is recorded
as a :class:`Rejection` rather than just a textual entry in an
``unknown`` list.  The :class:`RejectionKind` tells callers — and the
LLM that produced the text — *why* the parse failed, so the long tail
of unparseable inputs can be retried with a rephrasing or fed back as
schema feedback rather than disappearing into a bag of strings.

Each domain encoder result keeps its existing ``unknown: List[str]``
field for backwards compatibility and adds a parallel
``unknown_reasons: List[Rejection]`` carrying the structured form.

This module also hosts the small set of helpers every encoder needs to
*build* and *route* rejections so future encoders pick them up for free
instead of cloning the logic:

- :func:`propagate` — re-anchor a sub-expression's rejection on its
  parent's full input text.
- :func:`parse_literal_value` — validate a hex/decimal literal against
  the active :class:`BVProfile`, returning the int or a structured
  :class:`Rejection` (out-of-range, leading-zero ambiguity, or
  unrecognised shape).
- :func:`classify_solver_unknown` — translate Z3's ``reason_unknown()``
  string into ``SOLVER_TIMEOUT`` vs ``SOLVER_UNKNOWN``.
"""
from __future__ import annotations

from .session import solver_reason_unknown

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any

from .availability import z3

from .config import BVProfile


class RejectionKind(str, Enum):
    """Why the parser refused to encode a constraint.

    `str+Enum` mixin: instances ARE strings, so ``str(rk)`` and
    JSON serialisation work without a custom encoder. Trade-off:
    after a JSON round-trip
    (``json.dumps(rk)`` -> ``"lex_empty"`` -> ``json.loads`` ->
    plain ``str``), the loaded value is a bare string, not the
    enum member. Comparisons must use ``==`` (which works because
    ``str.__eq__`` compares values), NOT ``is`` (which compares
    object identity and the post-JSON value is a freshly-allocated
    str). Callers that match against `RejectionKind` values across
    serialisation boundaries should:

      * use ``rk == RejectionKind.LEX_EMPTY`` (correct), OR
      * coerce on load via ``RejectionKind(s)`` to get the canonical
        member back.

    Pre-fix the docstring didn't name this contract — a maintainer
    writing ``rk is RejectionKind.LEX_EMPTY`` post-deserialisation
    would silently get False on every comparison and the code path
    would never fire.
    """

    LEX_EMPTY = "lex_empty"
    """Tokeniser produced no tokens — input was empty or pure whitespace."""

    UNRECOGNIZED_FORM = "unrecognized_form"
    """Top-level structure didn't match any accepted condition pattern."""

    UNRECOGNIZED_OPERAND = "unrecognized_operand"
    """A token in operand position isn't a register, identifier, literal,
    NULL, or memory reference accepted by the encoder."""

    UNSUPPORTED_OPERATOR = "unsupported_operator"
    """An operator outside the accepted set appeared in the expression."""

    PARENS_NOT_SUPPORTED = "parens_not_supported"
    """Deprecated — kept for backward compatibility with downstream
    consumers that match on this value.  No encoder emits it any more:
    the path validator's expression parser now supports grouping
    parentheses via precedence climbing, and unbalanced cases emit
    :data:`UNBALANCED_PARENS` instead."""

    UNBALANCED_PARENS = "unbalanced_parens"
    """Input had ``(`` without a matching ``)`` (or vice versa).  Fired
    by the path validator's expression parser when the bracket structure
    of a grouping subexpression doesn't close cleanly, or by the
    condition-level balance check before dispatch."""

    MIXED_PRECEDENCE = "mixed_precedence"
    """Deprecated — kept for backward compatibility with downstream
    consumers that match on this value.  No encoder emits it any more:
    the path validator's expression parser now uses C operator precedence
    (``*`` > ``+ -`` > ``<< >>`` > ``|``) and accepts mixed-operator
    expressions directly.  Use parentheses to override precedence."""

    TRAILING_TOKENS = "trailing_tokens"
    """Tokens were left unconsumed after parsing (e.g. ``a b``)."""

    LITERAL_OUT_OF_RANGE = "literal_out_of_range"
    """Integer literal doesn't fit in the active profile width;
    accepting it would silently wrap inside ``z3.BitVecVal``."""

    LITERAL_AMBIGUOUS = "literal_ambiguous"
    """Decimal literal had a leading zero — ambiguous with C octal."""

    UNKNOWN_REGISTER = "unknown_register"
    """Token looked register-shaped but isn't in the active
    architecture's register set."""

    SOLVER_TIMEOUT = "solver_timeout"
    """Z3 returned ``unknown`` and reported the per-solver timeout was hit."""

    SOLVER_UNKNOWN = "solver_unknown"
    """Z3 returned ``unknown`` for some other reason (incomplete tactic,
    construct outside the decidable bitvector fragment)."""

    INPUT_TOO_LONG = "input_too_long"
    """A single condition string exceeded the configured character cap.
    Pre-parse bound on input size — defends the parser combinator against
    pathological inputs whose runtime is linear in length but whose total
    length is unboundedly large (e.g. a 1 MB string of operators).  The
    cap lives in the encoder (``smt_path_validator._MAX_CONDITION_CHARS``)
    so it can be tuned per call site if a real-target condition ever
    legitimately exceeds it. Because its contents are not inspected, this
    rejection cannot establish unchanged scalar state between guards."""

    TOO_MANY_CONDITIONS = "too_many_conditions"
    """The caller passed more conditions to ``check_path_feasibility``
    than the configured per-call cap.  Pre-parse bound on call shape —
    real findings have 1-10 conditions; tens of thousands is a signal of
    malformed upstream extraction or amplification.  The whole call
    degrades to ``feasible=None``; the rejection appears once in
    ``unknown_reasons``."""

    ASSIGNMENT_SHAPED = "assignment_shaped"
    """Condition looked like a program *statement* (assignment, compound
    assignment, increment/decrement) rather than a Boolean guard.
    Examples: ``input = realloc(input, n)``, ``count += 1``, ``ptr++``.

    These aren't path *conditions* — they're path *effects*.  Mixing
    them into the condition list is an LLM-extraction mistake: SMT
    expects an SSA-renamed view where every reference to a name
    denotes the same value, but an assignment between two guards on
    the same name means later occurrences refer to a DIFFERENT value.
    Path-validator entry points use this kind to mark value-flow segments.
    A native UNSAT core crossing an unmodeled mutation cannot refute the
    path. Independent contradictions within one segment remain useful.
    Call occurrences are always fresh, regardless of mutation markers."""

    UNMODELED_PROPERTY = "unmodeled_property"
    """The condition parsed, but the claimed property lies outside the
    bitvector model and its encoding is only a NECESSARY condition.
    Example: a one-gadget ``<addr> is writable`` constraint encodes as
    ``addr != 0`` — a crash state forcing the address non-null does not
    establish that the memory is mapped writable, so the constraint is
    reported undecided rather than satisfied. The refutation direction
    stays sound: a forced-null address is definitely not writable."""

    UNMODELED_STATE_EFFECT = "unmodeled_state_effect"
    """Input may expose mutable state or contain uninspected lexical structure.
    Opaque arguments, incomplete literals/comments and untranslated source tokens
    cannot establish purity or preserve scalar value
    identity across the call. As with rejected assignments, native core
    provenance must confine a refutation to one mutation-free segment."""


# RejectionKinds that no encoder emits any more but that we've kept in
# the enum for back-compat with downstream consumers that match on the
# string value. Constructing a `Rejection(kind=...)` with one of these
# is almost certainly a mistake — a freshly-written encoder rule that
# accidentally targets a stale category, or a refactor that moved
# semantics from PARENS_NOT_SUPPORTED → UNBALANCED_PARENS but missed a
# call site. Emit a DeprecationWarning at construction time so the
# misuse surfaces in tests / dev runs without breaking external
# consumers that only consume the string value via API output.
_DEPRECATED_KINDS = frozenset({
    RejectionKind.PARENS_NOT_SUPPORTED,
    RejectionKind.MIXED_PRECEDENCE,
})


@dataclass(frozen=True)
class Rejection:
    """Why a single constraint/condition couldn't participate in SMT analysis.

    ``text`` is the original input verbatim so callers can match it back
    to a source location.  ``kind`` is the machine-readable category;
    ``detail`` carries free-form context (e.g. the offending token);
    ``hint`` (when non-empty) names a concrete rephrasing that would let
    a retry succeed.
    """
    text: str
    kind: RejectionKind
    detail: str = ""
    hint: str = ""

    def __post_init__(self) -> None:
        kind = str.__str__(self.kind) if isinstance(self.kind, str) else self.kind
        if kind in _DEPRECATED_KINDS:
            import warnings
            warnings.warn(
                f"Rejection(kind={RejectionKind(kind).name}) is deprecated; "
                f"the parser no longer emits this category. "
                f"Use UNBALANCED_PARENS (for unbalanced groups) or "
                f"omit the rejection entirely (for precedence-mixed "
                f"expressions, which the parser now accepts).",
                DeprecationWarning,
                stacklevel=3,
            )


# ---------------------------------------------------------------------------
# Shared encoder helpers
# ---------------------------------------------------------------------------

# Anchored via .fullmatch() at the call site, so the patterns themselves
# are intentionally unanchored — they accept the whole token or nothing.
_HEX_LITERAL_RE = re.compile(r'0x[0-9a-f]+', re.IGNORECASE)
# Decimal literals may carry a leading `-` so source-form expressions
# like ``x > -10`` or ``errno == -EAGAIN`` (when the C macro expands
# to a literal) are parseable. Hex tokens denote unsigned-spelled bit
# patterns here. Source adapters may normalize a proven C negative hex
# constant to a signed decimal atom before submitting it.
_DEC_LITERAL_RE = re.compile(r'-?[0-9]+')


# propagate() appends a quoted source slice at the end of the detail.
_CAUSE_SUFFIX_RE = re.compile(
    r"""(?:^| )\(in: (?:'(?:[^'\\\x00-\x1f\x7f]|\\[^\x00-\x1f\x7f])*'"""
    r"""|"(?:[^"\\\x00-\x1f\x7f]|\\[^\x00-\x1f\x7f])*")\)\Z"""
)

def propagate(text: str, sub: Rejection) -> Rejection:
    """Re-anchor a sub-expression rejection on the full input text.

    Sub-parsers see only their own slice of input, so ``sub.text``
    starts out as that slice.  When bubbling up to the caller we
    replace it with ``text`` (the parent's full input) so consumers
    can match the rejection back to the original source.

    Carry the inner cause through the detail so chained propagations
    don't lose the cause location. Pre-fix the propagate sequence
    overwrote text at each hop without preserving the inner slice's
    text in the visible output:

        outer "(a + b) > 10"
          inner "a + b" → Rejection(text="a + b", detail="bad token")
          propagate("(a + b) > 10", sub) →
              Rejection(text="(a + b) > 10", detail="bad token")

    The operator saw "(a + b) > 10" with detail "bad token" and had
    no signal that the failure originated in the inner `a + b` slice
    — they had to re-parse the outer text to localise the cause.
    Three levels of propagation lost the inner context twice over.

    Append the inner slice to the detail when it differs from the
    new outer text, so the cause-chain stays visible:

        Rejection(text="(a + b) > 10",
                  detail="bad token (in: 'a + b')")

    Idempotent: if the sub.text already matches the new outer text
    (caller propagates a same-level rejection), no annotation is
    added — keeps the message clean for non-chained cases.
    """
    text = str.__str__(text)
    sub_text = str.__str__(sub.text)
    detail = str.__str__(sub.detail)
    if sub_text and sub_text != text and _CAUSE_SUFFIX_RE.search(detail) is None:
        # Truncate inner-text rendering at 80 chars so a deeply
        # nested expression doesn't blow up the rejection message.
        inner = sub_text if len(sub_text) <= 80 else sub_text[:77] + "..."
        detail = f"{detail} (in: {inner!r})" if detail else f"(in: {inner!r})"
    return Rejection(text, sub.kind, detail, sub.hint)


# This bounds diagnostic rendering only; profile admission is unchanged.
_MAX_RENDERED_RANGE_BITS = 4096


def parse_literal_value(
    tok: str,
    profile: BVProfile,
    *,
    outer_text: str | None = None,
) -> int | Rejection:
    """Validate and convert a literal token, or return a structured rejection.

    The profile must be an exact BVProfile value. Subclasses and duck-typed
    profiles can change width or signedness between validation and use.

    Centralised so atom-position literals and bitmask-form literals
    across all encoders reject the same things:

    - Out-of-range for ``profile.width`` (would silently wrap inside
      ``z3.BitVecVal``, e.g. ``0x100`` at uint8 → 0, producing a
      misleading verdict) → :data:`RejectionKind.LITERAL_OUT_OF_RANGE`.
    - Leading-zero decimals (octal in C, ambiguous if interpreted as
      base-10) → :data:`RejectionKind.LITERAL_AMBIGUOUS`.
    - Decimal conversion refused by the runtime's digit budget
      → :data:`RejectionKind.INPUT_TOO_LONG`; the budget is not raised.
    - Anything that isn't a clean hex or decimal literal
      → :data:`RejectionKind.UNRECOGNIZED_OPERAND`.

    Text-anchoring contract: by default the returned ``Rejection.text``
    is the per-token slice (``tok``), and the caller is expected to
    call :func:`propagate` to re-anchor on the parent expression's
    text. Pre-fix every caller that forgot the propagate step
    surfaced rejections to consumers with `text=tok` only — useful
    for the LITERAL_AMBIGUOUS / OUT_OF_RANGE messages but unhelpful
    for source-location lookup since the operator can't grep for a
    bare token like `0x100` in a 5000-line constraint set. Pass
    ``outer_text=<parent expression>`` to self-anchor: the function
    stores ``outer_text`` in ``Rejection.text`` and folds the token
    into the detail message, removing the propagate dependency.
    """
    # A mutable dispatch protocol cannot select one range here and a
    # different native width when the caller constructs the literal.
    if type(profile) is not BVProfile:
        raise ValueError("literal profile must be an exact BVProfile value")
    # Interpret the stored source characters, not subclass conversion hooks.
    tok = str.__str__(tok)
    # Text anchor: prefer caller-supplied outer expression when
    # provided, otherwise the bare token. Conversion-budget refusals retain
    # this anchor without repeating an oversized token in their detail.
    text = str.__str__(outer_text) if outer_text is not None else tok
    is_hex = bool(_HEX_LITERAL_RE.fullmatch(tok))
    if is_hex:
        v = int(tok, 16)
    elif _DEC_LITERAL_RE.fullmatch(tok):
        # Leading-zero check applies only to the magnitude — `-01234`
        # has the same C-octal ambiguity as `01234`. Skip the sign
        # before checking.
        magnitude = tok.lstrip("-")
        if len(magnitude) > 1 and magnitude[0] == "0":
            return Rejection(
                text, RejectionKind.LITERAL_AMBIGUOUS,
                f"leading-zero decimal is ambiguous with C octal (token {tok!r})",
                hint="rewrite as hex (0x...) or strip the leading zero",
            )
        try:
            v = int(tok)
        except ValueError:
            return Rejection(
                text, RejectionKind.INPUT_TOO_LONG,
                "decimal literal exceeds the runtime integer conversion limit",
                hint="use a shorter decimal or an equivalent hexadecimal literal within the selected profile",
            )
    else:
        return Rejection(
            text, RejectionKind.UNRECOGNIZED_OPERAND,
            f"token {tok!r} is not a hex or decimal literal",
        )
    # Range check, with hex vs decimal distinction:
    #
    # * Hex literals are BIT PATTERNS. `0x80000000` at int32
    #   profile represents the underlying bit pattern of -2^31,
    #   which IS representable as signed int32 (just at the
    #   negative end of two's complement). Allow up to 2^width
    #   regardless of signedness — width caps what the bit
    #   pattern can encode, signedness only changes how Z3
    #   *interprets* the value during model rendering.
    #
    # * Decimal literals are NUMERICAL values. `200` at int8
    #   profile (signed, range -128..127) doesn't fit even though
    #   the bit pattern (0xC8) does — Z3 would silently
    #   reinterpret it as -56, producing a verdict that didn't
    #   match the source intent. Cap decimal literals at
    #   2^(width-1) for signed profiles, with the asymmetric negative
    #   endpoint admitted below.
    #
    # Pre-batch-210 the check used `v >= (1 << profile.width)`
    # uniformly, which over-accepted decimal literals (the `200`
    # at int8 case). Batch 210 over-corrected by tightening BOTH
    # paths, which over-rejected hex literals like `0x80000000`
    # at int32. This split restores hex support while keeping the
    # decimal sign-discipline.
    if is_hex or not profile.signed:
        outside_range = v < 0 or v.bit_length() > profile.width
    else:
        # Complementing negatives retains the asymmetric signed minimum.
        magnitude_bits = v.bit_length() if v >= 0 else (~v).bit_length()
        outside_range = magnitude_bits >= profile.width
    if outside_range:
        if is_hex:
            range_desc = f"{profile.width}-bit range"
        else:
            range_desc = f"{profile.describe()} range"
        if profile.width <= _MAX_RENDERED_RANGE_BITS:
            if is_hex or not profile.signed:
                lower_inclusive, upper_exclusive = 0, 1 << profile.width
            else:
                upper_exclusive = 1 << (profile.width - 1)
                lower_inclusive = -upper_exclusive
            range_bounds = f"{lower_inclusive:#x}..{upper_exclusive - 1:#x}"
        elif is_hex or not profile.signed:
            range_bounds = f"0x0..(2**{profile.width})-1"
        else:
            range_bounds = f"-(2**{profile.width - 1})..(2**{profile.width - 1})-1"
        return Rejection(
            text, RejectionKind.LITERAL_OUT_OF_RANGE,
            f"value {v:#x} (from token {tok!r}) outside {range_desc} "
            f"({range_bounds})",
        )
    return v


# Failure modes ``classify_solver_unknown`` tolerates from
# ``reason_unknown()`` — see the comment in the function body. Built
# once at import time (``z3`` may be None when the soft dependency is
# missing, in which case only the stdlib pair applies) and named so the
# ``except`` clause is a statically-recognisable exception tuple.
_REASON_UNKNOWN_RAISES: tuple[type[BaseException], ...] = (
    AttributeError,
    RuntimeError,
    *((z3.Z3Exception,) if hasattr(z3, "Z3Exception") else ()),
)


def classify_solver_unknown(solver: Any) -> RejectionKind:
    """Map Z3's ``reason_unknown()`` string to a :class:`RejectionKind`.

    Z3 reports ``"timeout"`` (or, on some builds, ``"canceled"``) when
    the per-solver timeout fires; anything else is grouped under
    :data:`RejectionKind.SOLVER_UNKNOWN` (incomplete tactic, undecidable
    fragment, ...).
    """
    # Catch the specific failure modes Z3 may exhibit — bare
    # `except Exception` swallowed programming bugs introduced by
    # future maintainers (AttributeError if `solver` is the wrong
    # type, NameError, etc.) and silently mis-classified them as
    # SOLVER_UNKNOWN. Z3's `reason_unknown` may legitimately raise
    # `z3.Z3Exception` (no model available — solver hasn't been
    # called yet; called after add() during reset; etc.) or
    # `RuntimeError` from the wrapping in some Z3 builds. Also
    # tolerate AttributeError specifically — caller passing None or
    # a stub object is explicit-enough that we shouldn't crash, but
    # narrower TypeError-level mismatches should propagate.
    try:
        reason = (solver_reason_unknown(solver) or "").lower()
    except _REASON_UNKNOWN_RAISES:
        return RejectionKind.SOLVER_UNKNOWN
    if "timeout" in reason or "canceled" in reason or "cancelled" in reason:
        return RejectionKind.SOLVER_TIMEOUT
    return RejectionKind.SOLVER_UNKNOWN
