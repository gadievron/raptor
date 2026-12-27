"""Caller-side gate on clean-refuted SMT promotions.

An SMT receipt earned against a self-refuted hypothesis is
intra-procedural by construction: the solver models one function's
arithmetic and guards and cannot see caller-side invariants (an
entry-check helper pinning a size parameter, call sites passing only
compile-time constants, callers passing lengths bounded by real
objects).  Before such a receipt lifts a clean outcome to finding,
this gate re-derives the receipt's own precondition — the parameter
the verb actually solved over — and adjudicates it at the in-repo
call sites through the api_boundary channel.

For source array/overflow obligations with an explicit target ABI, a
separate confined checker evaluates complete literal call tuples. Its
evidence is conditional on entry to an unconditional same-file wrapper;
it does not establish application-entry reachability. Generic bounded
contracts lack a numeric relation and cannot prove sizeof arguments safe.

Decision semantics (promotion-only — nothing here demotes below
suspicious, and the receipt itself is never weakened):

* a concrete in-repo call site does NOT uphold the precondition →
  ``promote``, with the violating site cited;
* every in-repo call site upholds it (channel ``refuted``) → ``hold``:
  the outcome stays suspicious with the receipt;
* external-only callers, undecidable sites, or a receipt that binds
  no callee parameter → ``hold`` with the honest reason — never a
  silent pass-through in either direction;
* an evaluation error → ``hold`` (fail-closed) with the error class
  on the decision: an errored check is not caller evidence in either
  direction, and on this lane a wrongly-promoted receipt mints a
  false finding while a wrongly-held one keeps everything at
  suspicious-with-receipt.

Operand re-derivation uses the shared arithmetic-claim parser and sweep
operand adapters so the gate checks the variables the verb solved over.
Operands that appear in the mechanism only as member accesses (``x->y`` /
``x.y``) never bind: a same-named parameter would make the gate
adjudicate the wrong variable, promoting or holding on evidence about
a different value.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

from .api_boundary import (
    BOUNDED_CONST_EVIDENCE_MARKER,
    ApiBoundaryResult,
    Contract,
    adjudicate_contract,
    _parse_param_names,
)
from .arithmetic_claim import parse_arithmetic_claim
from .sweep import (
    _extract_oob_operands,
    _extract_ptr_operand,
)

logger = logging.getLogger(__name__)

#: suppressions.jsonl verdict tag for held promotions.
GATE_VERDICT = "smt_promotion_caller_gate"

#: Cap on distinct parameter contracts adjudicated per receipt (each
#: adjudication is a bounded tree scan).
_MAX_CONTRACTS = 3


@dataclass
class CallerGateDecision:
    """Outcome of one caller-side gate evaluation."""

    action: str            # "promote" | "hold"
    reason: str            # journal-ready, names sites/counts
    precondition: str = ""  # contract description ("" when unbindable)
    site_count: int = 0
    citation: str = ""     # violating-site citation on promote
    # confirmed | refuted | inconclusive | unbindable | error
    channel_outcome: str = ""
    error_class: str = ""  # exception class name on channel_outcome=error
    details: dict = field(default_factory=dict)


def _appears_bare(operand: str, text: str) -> bool:
    """Require bare roles in raw and normalised receipt text.

    Normalisation is an additional refusal check, never new binding
    authority. Reuse the source view's comment and ambiguity handling.
    """
    if not _bare_occurrence_in_text(operand, text):
        return False
    logical = text.replace("\\\r\n", "").replace("\\\n", "")
    if logical == text and "/*" not in text and "//" not in text:
        return True
    from .source_view import sanitized_view_with_status

    view = sanitized_view_with_status(logical, language="cpp", keep_strings=True)
    if view.ambiguous:
        return False
    return _bare_occurrence_in_text(operand, view.text)


def _bare_occurrence_in_text(operand: str, text: str) -> bool:
    """True when *operand* occurs outside a member or qualified name.

    An operand seen only as ``x->operand`` / ``x.operand`` names a
    field, not the callee parameter of the same name — binding it
    would adjudicate the wrong variable.
    """
    for m in re.finditer(rf"\b{re.escape(operand)}\b", text):
        start = m.start()
        # Receipt prose can quote an individual operand and place source
        # whitespace after a member/scope operator.
        if (start > 0 and text[start - 1] in "`'\"" and m.end() < len(text)
                and text[m.end()] == text[start - 1]):
            start -= 1
        while start > 0 and text[start - 1].isspace():
            start -= 1
        prefix = text[max(0, start - 2):start]
        if prefix.endswith(("->", ".", "::")):
            continue
        return True
    return False


def _receipt_preconditions(
    verb: str,
    mechanism: str,
    param_names: list[str],
    source: str,
) -> list[Contract]:
    """Caller obligations implied by an SMT receipt's own claim.

    Binds the operands the verb solved over (re-derived with the same
    extraction the verb used) to the callee's parameters.  Only
    parameter-valued operands that appear bare in the mechanism yield
    contracts — a wrap driven purely by locals or struct fields has
    no caller-checkable precondition, and a member-access operand
    (``c->cb``) must not bind a same-named parameter.  Verbs whose
    checks range over whole-function structure rather than named
    operands (lock discipline, path validation, integer narrowing)
    bind nothing here.
    """
    if not param_names or not verb:
        return []
    bare_verb = verb.split(":")[-1] if verb.startswith("smt:") else verb
    operands: list[str] = []
    kind = "bounded"
    if bare_verb == "check-null-deref":
        kind = "null"
        ptr = _extract_ptr_operand(mechanism)
        if ptr:
            operands = [ptr]
    elif bare_verb == "check-overflow":
        claim = parse_arithmetic_claim(mechanism)
        operands = list(claim.operands) if claim is not None else []
    elif bare_verb == "check-array-bounds":
        from .array_bounds import parse_array_access_claim
        access = parse_array_access_claim(mechanism)
        operands = [access[1]] if access is not None else []
    elif bare_verb == "check-oob":
        index, size = _extract_oob_operands(mechanism, source)
        operands = [op for op in (index, size) if op]
    contracts: list[Contract] = []
    for op in operands:
        if op not in param_names:
            continue
        if not _appears_bare(op, mechanism):
            continue
        if any(c.param == op for c in contracts):
            continue
        contracts.append(Contract(
            kind=kind, param=op, param_index=param_names.index(op),
        ))
        if len(contracts) >= _MAX_CONTRACTS:
            break
    return contracts


def _hold(
    reason: str,
    *,
    precondition: str = "",
    site_count: int = 0,
    channel_outcome: str = "",
    error_class: str = "",
) -> CallerGateDecision:
    return CallerGateDecision(
        action="hold",
        reason=reason,
        precondition=precondition,
        site_count=site_count,
        channel_outcome=channel_outcome,
        error_class=error_class,
    )


def _inconclusive_reason(result: ApiBoundaryResult) -> str:
    """Hold prose for an inconclusive channel outcome.

    When every undecided site is a compile-time constant the generic
    "could not be structurally decided" reads as caller doubt; what is
    actually known is stronger and different — the callers pin the
    value, and only the missing numeric bound blocks adjudication.
    """
    undecided = [s for s in result.sites if s.verdict == "undecided"]
    pinned = [
        s for s in undecided
        if BOUNDED_CONST_EVIDENCE_MARKER in (s.evidence or "")
    ]
    if undecided and len(pinned) == len(undecided):
        return (
            f"caller-contract gate: {len(pinned)} call site(s) bind "
            "the operand to constants; no numeric bound available to "
            "adjudicate"
        )
    return f"caller-contract gate: {result.reason}"


def evaluate_caller_gate(
    target_path: Path,
    file_path: str,
    function_name: str,
    verb: str,
    mechanism: str,
    *,
    source: str = "",
    def_span: tuple[int, int] | None = None,
    inventory: dict | None = None,
    integer_abi=None,
) -> CallerGateDecision:
    """Adjudicate one clean-refuted SMT receipt's precondition at the
    reviewed function's in-repo call sites.  See module docstring for
    the decision semantics.  Never raises: an evaluation error
    fail-closes to a hold carrying the error class, so the caller can
    stamp the errored consult distinctly from a knob-off run."""
    try:
        return _evaluate_caller_gate(
            target_path,
            file_path,
            function_name,
            verb,
            mechanism,
            source=source,
            def_span=def_span,
            inventory=inventory,
            integer_abi=integer_abi,
        )
    except Exception as e:
        logger.warning(
            "caller gate evaluation errored for %s:%s — holding the "
            "promotion (fail-closed)",
            file_path, function_name, exc_info=True,
        )
        return _hold(
            f"caller-contract gate: evaluation errored "
            f"({type(e).__name__}) — receipt held at suspicious; an "
            "errored check is not caller evidence in either direction",
            channel_outcome="error",
            error_class=type(e).__name__,
        )


def _evaluate_caller_gate(
    target_path: Path,
    file_path: str,
    function_name: str,
    verb: str,
    mechanism: str,
    *,
    source: str = "",
    def_span: tuple[int, int] | None = None,
    inventory: dict | None = None,
    integer_abi=None,
) -> CallerGateDecision:
    target_path = Path(target_path)
    # ``file_path`` arrives from receipt records (LLM-writable): the
    # bare ``target_path / file_path`` join this replaced let an
    # absolute path REPLACE the base and a ``../`` walk out of it
    # (pathlib join semantics), reading arbitrary host files into
    # ``defining_source`` — which feeds param parsing and the
    # api_boundary adjudication. Contained + capped + fd-checked
    # regular; an escaping or unreadable path reads as "no defining
    # source", the existing degrade.
    from .integer_abi import resolve_integer_abi
    from .literal_call_gate import evaluate_literal_caller_gate
    if resolve_integer_abi(integer_abi) is not None and verb.removeprefix("smt:") in {"check-overflow", "check-array-bounds"}:
        from .literal_call_observation import read_literal_call_source
        defining_source = read_literal_call_source(target_path, file_path) or ""
        return evaluate_literal_caller_gate(file_path, function_name, verb.removeprefix("smt:"), mechanism,
                                            defining_source=defining_source, source=source, integer_abi=integer_abi)
    from core.source import read_contained
    defining_source = read_contained(target_path, file_path) or ""
    param_names = (
        _parse_param_names(defining_source, function_name)
        if defining_source else []
    )
    contracts = _receipt_preconditions(verb, mechanism, param_names, source)
    if not contracts:
        return _hold(
            f"caller-contract gate: the {verb} receipt binds no "
            f"caller-checkable precondition (no solved operand is a "
            f"parameter of {function_name})",
            channel_outcome="unbindable",
        )

    adjudicated: list[tuple[Contract, ApiBoundaryResult]] = []
    for contract in contracts:
        res = adjudicate_contract(
            target_path,
            file_path,
            function_name,
            contract,
            inventory=inventory,
            def_span=def_span,
        )
        if res.outcome == "confirmed":
            return CallerGateDecision(
                action="promote",
                reason=res.reason,
                precondition=contract.describe(),
                site_count=len(res.sites),
                citation=res.reason,
                channel_outcome="confirmed",
            )
        if res.outcome == "skipped":
            # A did-not-look result adjudicates nothing: it must not
            # join the all-refuted quantifier below (a skip-only set
            # would vacuously read "all call sites uphold the
            # precondition" and mint a refuted-grade hold from zero
            # adjudications).
            continue
        adjudicated.append((contract, res))

    if not adjudicated:
        return _hold(
            "caller-contract gate: no contract could be adjudicated "
            "(every channel result was a did-not-look skip)",
            precondition="; ".join(c.describe() for c in contracts),
            channel_outcome="inconclusive",
        )

    described = "; ".join(c.describe() for c, _ in adjudicated)
    if all(res.outcome == "refuted" for _, res in adjudicated):
        n = max(len(res.sites) for _, res in adjudicated)
        reason = (
            f"caller-contract gate: all {n} call site(s) uphold the "
            f"precondition ({described})"
        )
        if any(not res.enumeration_complete for _, res in adjudicated):
            reason += " — enumeration not verified complete"
        return _hold(
            reason,
            precondition=described,
            site_count=n,
            channel_outcome="refuted",
        )

    first_inconclusive = next(
        res for _, res in adjudicated if res.outcome != "refuted"
    )
    return _hold(
        _inconclusive_reason(first_inconclusive),
        precondition=described,
        site_count=len(first_inconclusive.sites),
        channel_outcome="inconclusive",
    )
