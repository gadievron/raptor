"""SMT path feasibility for LLM-generated cross-function paths.

Extracts branch conditions from flow traces and annotations, builds
condition sets for source-to-sink paths, and checks their mathematical
satisfiability via the ``validate-path`` SMT verb. These inputs are not a
source-semantics model: SAT does not prove a defect, and UNSAT does not
refute a finding across all possible paths.

Integration patterns:
1. Inline with /audit review — after an LLM generates a hypothesis
   about a path being reachable, extract conditions and validate.
2. Post-sweep — bulk-check all flow traces that have path_conditions.
3. As an evidence tool — review_fn can call check_path_feasibility()
   and include the result in the annotation.

Condition extraction:
- Flow traces carry ``path_conditions`` per step (from --trace)
- Annotations may record conditions in metadata
- LLM hypotheses that reference specific branch conditions
"""

from __future__ import annotations

import logging
import re
from unicodedata import category as _unicode_category
from dataclasses import dataclass, field
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .sweep import SweepResult

from core.smt_solver._validation import require_bool
from core.smt_solver.call_arguments import _lexeme_at

logger = logging.getLogger(__name__)
_PREDICATE_JOIN_RE = re.compile(
    r"(?:and|or|unless|xor|(?-i:bitand|bitor|and_eq|or_eq|xor_eq|not_eq|compl))\b",
    re.IGNORECASE,
)


def _require_condition_text(text: Any) -> str:
    if not isinstance(text, str) or not str.strip(text):
        raise ValueError("path-condition text must be a non-empty string")
    return text


@dataclass
class PathCondition:
    text: str
    negated: bool = False
    source: str = ""

    def __post_init__(self):
        require_bool(self.negated, argument="negated")

    def to_smt_condition(self) -> str | dict[str, Any]:
        require_bool(self.negated, argument="negated")
        _require_condition_text(self.text)
        if self.negated:
            return {"text": self.text, "negated": True}
        return self.text


@dataclass
class FeasibilityResult:
    feasible: bool | None = None
    conditions: list[PathCondition] = field(default_factory=list)
    reasoning: str = ""
    error: str = ""


def _trace_conditions(raw: Any, source: str) -> list[PathCondition]:
    """Admit a complete condition collection without dropping malformed cells."""
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        raise ValueError("path_conditions must be a string or a list")
    conditions = []
    for value in list.__iter__(raw):
        if isinstance(value, str):
            conditions.append(PathCondition(_require_condition_text(value), source=source))
        elif isinstance(value, dict):
            conditions.append(PathCondition(
                _require_condition_text(dict.get(value, "text")),
                negated=dict.get(value, "negated", False), source=source,
            ))
        else:
            raise ValueError("each path condition must be a string or a text record")
    return conditions


def _extract_conditions_from_flow_trace(
    trace: dict[str, Any],
) -> list[PathCondition]:
    """Extract branch conditions from a flow trace's steps.

    Flow traces from /understand --trace may carry per-step
    path_conditions in two formats:
    - List of strings: ["size > 0", "buf != NULL"]
    - List of dicts: [{"text": "size > 0", "negated": false}]

    Condition collections and cells must be complete, with nonempty text
    and Boolean polarity. Invalid metadata raises ValueError so the enclosing
    check can decline the entire trace rather than solve a shortened subset.
    """
    if not isinstance(trace, dict):
        raise ValueError("flow trace must be a dictionary")
    conditions = []

    raw_steps = dict.get(trace, "steps", dict.get(trace, "hops", []))
    if not isinstance(raw_steps, list):
        # LLM-authored traces can carry ``steps: null`` or scalar
        # shapes; degrade to no steps rather than raising.
        raw_steps = []
    for step in list.__iter__(raw_steps):
        if not isinstance(step, dict):
            # LLM-authored traces can carry malformed steps.
            continue
        source = dict.get(step, "definition", dict.get(step, "file", ""))
        if isinstance(source, str):
            source = source if str.__len__(source) else ""
        else:
            source = source or ""
        conditions.extend(_trace_conditions(
            dict.get(step, "path_conditions", []), source,
        ))

    conditions.extend(_trace_conditions(dict.get(trace, "path_conditions", []), "trace"))

    return conditions


def _atomic_predicate_context(text: str, start: int, end: int) -> bool:
    """Reject expression fragments around a complete extraction candidate.

    Parentheses may enclose a prose predicate, but cannot hide its negation
    or a continuation outside the wrapper. Inspect adjacent tokens by index
    rather than repeatedly copying the entire preceding hypothesis.
    """
    left, wrappers = start - 1, 0
    while left >= 0:
        if text[left].isspace():
            left -= 1
        elif text[left] == "(":
            if left > 0 and text[left - 1] in ")]":
                return False
            prefix_end = left
            while prefix_end > 0 and text[prefix_end - 1].isspace():
                prefix_end -= 1
            prefix_start = prefix_end
            while prefix_start > 0 and (
                text[prefix_start - 1].isalnum() or text[prefix_start - 1] == "_"
            ):
                prefix_start -= 1
            prefix = text[prefix_start:prefix_end].lower()
            if prefix == "that":
                previous_end = prefix_start
                while previous_end > 0 and text[previous_end - 1].isspace():
                    previous_end -= 1
                previous_start = previous_end
                while previous_start > 0 and text[previous_start - 1].isalpha():
                    previous_start -= 1
                if text[previous_start:previous_end].lower() == "provided":
                    prefix = "provided that"
                    prefix_start = previous_start
            if prefix and prefix not in {"if", "when", "where", "assuming", "provided that"}:
                if prefix_end == left:
                    return False
                prefix_start = left
            wrappers += 1
            left = prefix_start - 1
        else:
            break
    if left >= 0 and (
        text[left] in ".:<>!=~?+-*/%&|^[\\" or _unicode_category(text[left]) in {"Sm", "Mn", "Mc", "Me", "Cf"}
    ):
        return False
    word_end = left + 1
    while left >= 0 and (text[left].isalnum() or text[left] == "_"):
        left -= 1
    word = text[left + 1:word_end]
    if (word.lower() in {"and", "or", "not", "unless", "xor"}
            or word in {"compl", "bitand", "bitor", "and_eq", "or_eq", "xor_eq", "not_eq"}):
        return False

    if (end + 1 < len(text) and text[end] == "'"
            and (text[end + 1].isalnum() or text[end + 1] == "_")):
        return False
    right = end
    while right < len(text) and text[right].isspace():
        right += 1
    for _ in range(wrappers):
        if right >= len(text) or text[right] != ")":
            return False
        right += 1
        while right < len(text) and text[right].isspace():
            right += 1
    if right < len(text) and (text[right].isalnum() or text[right] == "_"):
        operand_start = end
        while operand_start > start and (
            text[operand_start - 1].isalnum() or text[operand_start - 1] == "_"
        ):
            operand_start -= 1
        if text[operand_start:end] in {"not", "compl"}:
            return False
    if right < len(text) and (
        text[right] in "+-*/%&|^<>=!~?:[()]\\" or _unicode_category(text[right]) in {"Sm", "Mn", "Mc", "Me", "Cf"}
    ):
        return False
    if right < len(text) and text[right] == ".":
        following = right + 1
        while following < len(text) and text[following].isspace():
            following += 1
        if following < len(text) and (text[following].isalnum() or text[following] == "_"):
            return False
    return _PREDICATE_JOIN_RE.match(text, right) is None


def _extract_conditions_from_hypothesis(
    hypothesis: str,
) -> list[PathCondition]:
    """Best-effort extraction of branch conditions from LLM hypothesis text.

    Looks for patterns like:
    - "if (size > MAX_BUF)" or "when len < 0"
    - "assuming X is non-null" → X != NULL
    - "provided that Y > 0"

    Extract atomic comparisons only; do not shorten arithmetic, call,
    member-access, or Boolean expressions into different predicates.
    These remain tentative predicates, not source reachability evidence.
    """

    hypothesis = str.__str__(hypothesis)

    # Gated optional paren — the naive ``\(?\s*`` pair was
    # quadratic on a keyword followed by a whitespace run.
    # \b pins each attempt to a word start: unanchored, a hostile
    # word run retries every suffix — quadratic. A mid-word keyword
    # ('elif' read as 'if') was a false token, not a condition.
    if_patterns = re.finditer(
        r'\b(?:if|when|where|provided\s+that|assuming)\b\s*(\(\s*)?'
        r'([a-zA-Z_]\w*\s*(?:<=|>=|==|!=|<|>)\s*'
        r'(?:0x[0-9a-fA-F]+|[a-zA-Z_]\w*|\d+))'
        # A parenthesized atom must reach its closing delimiter. Otherwise
        # prevent expression truncation and RHS-token backtracking.
        r'(?(1)\s*\)|(?!\w)(?!\s*(?:[-+*/%&|^<>=!~?:{\[(]|\.(?=\s*\w)|\b(?:and|or)\b)))',
        hypothesis,
        re.IGNORECASE,
    )
    conditions = [PathCondition(
            text=match.group(2).strip(),
            source="hypothesis",
        ) for match in if_patterns if _atomic_predicate_context(hypothesis, *match.span())]

    null_patterns = re.finditer(
        r'\b([A-Za-z_][A-Za-z0-9_]*)\s+is\s+(?:non-null|not\s+null)(?![\w-])',
        hypothesis,
        re.IGNORECASE,
    )
    conditions.extend(PathCondition(
            text=f"{match.group(1)} != NULL",
            source="hypothesis",
        ) for match in null_patterns if _atomic_predicate_context(hypothesis, *match.span()))

    nonneg_patterns = re.finditer(
        r'\b([A-Za-z_][A-Za-z0-9_]*)\s+(?:is|must\s+be)\s+(non-negative|positive|greater\s+than\s+zero)(?![\w-])',
        hypothesis,
        re.IGNORECASE,
    )
    conditions.extend(PathCondition(
            text=f"{match.group(1)} {'>=' if match.group(2).lower() == 'non-negative' else '>'} 0",
            source="hypothesis",
        ) for match in nonneg_patterns if _atomic_predicate_context(hypothesis, *match.span()))

    return conditions


def _annotation_condition_parts(text: str) -> list[str]:
    """Split metadata separators without changing a condition's contents.

    Incomplete literals or groups remain one complete record for downstream
    handling rather than contributing a shortened collection of predicates.
    """
    closing = {"(": ")", "[": "]", "{": "}"}
    stack: list[str] = []
    parts: list[str] = []
    start = index = 0
    while index < len(text):
        if text[index] == "`":
            closing_quote = text.find("`", index + 1)
            if closing_quote < 0:
                return [text]
            index = closing_quote + 1
            continue
        end, opaque = _lexeme_at(text, index)
        if opaque is not None:
            if not opaque.closed:
                return [text]
            index = end
            continue
        if end > index + 1:
            index = end
            continue
        char = text[index]
        if char in closing:
            stack.append(closing[char])
        elif char in ")]}":
            if not stack or stack.pop() != char:
                return [text]
        elif char == ";" and not stack:
            parts.append(text[start:index])
            start = index + 1
        index += 1
    if stack:
        return [text]
    parts.append(text[start:])
    return parts


def extract_conditions_from_annotation(
    annotation_metadata: dict[str, str],
    annotation_body: str = "",
) -> list[PathCondition]:
    """Extract conditions from annotation metadata and body."""
    conditions = []

    cond_str = dict.get(annotation_metadata, "path_conditions", "")
    if isinstance(cond_str, str):
        cond_str = str.__str__(cond_str)
    if cond_str:
        for part in _annotation_condition_parts(cond_str):
            part = part.strip()
            if part:
                conditions.append(PathCondition(
                    text=part, source="annotation",
                ))

    if isinstance(annotation_body, str):
        annotation_body = str.__str__(annotation_body)
    if annotation_body:
        conditions.extend(_extract_conditions_from_hypothesis(annotation_body))

    return conditions


def _feasibility_from_sweep(
    result: SweepResult, condition_snapshot: list[PathCondition],
) -> FeasibilityResult:
    """Format stored sweep-result data without invoking container overrides."""
    # The sweep's outcome is about claim admission; these explicit
    # details answer only the mathematical question about our inputs.
    errors = list.copy(result.errors)
    raw_details = result.details
    details = dict(dict.items(raw_details)) if raw_details is not None else {}
    raw_output = result.raw_output
    if isinstance(raw_output, str):
        raw_output = str.__str__(raw_output)
    outcome = str.__str__(result.outcome)
    if errors:
        return FeasibilityResult(
            conditions=condition_snapshot,
            reasoning=raw_output or "SMT path-condition query failed",
            error="; ".join(errors),
        )
    if "smt_available" in details and type(details["smt_available"]) is not bool:
        return FeasibilityResult(
            conditions=condition_snapshot,
            reasoning="invalid SMT availability metadata",
            error="invalid SMT result field smt_available: expected a boolean",
        )
    if details.get("smt_available") is False:
        return FeasibilityResult(
            conditions=condition_snapshot, reasoning="SMT solver unavailable",
        )
    for field_name in ("unknown", "unknown_reasons"):
        if field_name in details and not isinstance(details[field_name], list):
            return FeasibilityResult(
                conditions=condition_snapshot,
                reasoning="invalid SMT completeness metadata",
                error=f"invalid SMT result field {field_name}: expected a list",
            )
    unknown = details.get("unknown")
    if isinstance(unknown, list):
        unknown = list.copy(unknown)
    unknown_reasons = details.get("unknown_reasons")
    if isinstance(unknown_reasons, list):
        unknown_reasons = list.copy(unknown_reasons)
    partial = bool(unknown or unknown_reasons)
    scope = details.get("oracle_scope")
    if isinstance(scope, str):
        scope = str.__str__(scope)
    if scope == "supplied-predicates":
        feasible = details.get("feasible")
        return FeasibilityResult(
            feasible=feasible if isinstance(feasible, bool) and not (feasible and partial) else None,
            conditions=condition_snapshot,
            reasoning=("encoded predicate subset is satisfiable; complete conjunction unavailable"
                       if feasible is True and partial else raw_output or "predicate feasibility observation"),
        )
    if outcome == "confirmed":
        return FeasibilityResult(
            feasible=None if partial else True,
            conditions=condition_snapshot,
            reasoning=("encoded predicate subset is satisfiable; complete conjunction unavailable"
                       if partial else raw_output or "conditions are satisfiable"),
        )
    if outcome == "refuted":
        return FeasibilityResult(
            feasible=False,
            conditions=condition_snapshot,
            reasoning=raw_output or "conditions are unsatisfiable",
        )
    return FeasibilityResult(
        feasible=None,
        conditions=condition_snapshot,
        reasoning=raw_output or "inconclusive",
        error="; ".join(errors) if errors else "",
    )



def _condition_transport_payload(condition: PathCondition) -> str | dict[str, Any]:
    """Snapshot stored characters for the exact-type JSON boundary.

    Keep the public condition conversion and the original condition object
    unchanged. Its validation still runs before payload normalization.
    """
    payload = condition.to_smt_condition()
    if isinstance(payload, str):
        return str.__str__(payload)
    record = dict(dict.items(payload))
    record["text"] = str.__str__(record["text"])
    return record


def check_path_feasibility(
    conditions: Sequence[PathCondition],
    *,
    profile: str | None = None,
) -> FeasibilityResult:
    """Check whether a set of path conditions are jointly satisfiable.

    Delegates to the validate-path SMT verb via run_smt_sweep.
    Returns a FeasibilityResult with the solver's verdict.
    """
    condition_snapshot: list[PathCondition] = []
    try:
        condition_snapshot = list(conditions)
        conditions = condition_snapshot
        if not conditions:
            return FeasibilityResult(
                feasible=None,
                reasoning="no conditions to check",
            )
        smt_conditions = [_condition_transport_payload(c) for c in conditions]

        from .sweep import run_smt_sweep

        smt_args: dict[str, Any] = {"conditions": smt_conditions}
        if profile is not None:
            smt_args["profile"] = str.__str__(profile)

        result = run_smt_sweep(
            file_path="(path-check)",
            function_name="(path-check)",
            verb="validate-path",
            smt_args=smt_args,
        )

        return _feasibility_from_sweep(result, condition_snapshot)

    except Exception as exc:
        try:
            detail = str(exc)
        except Exception:
            detail = "exception detail unavailable"
        return FeasibilityResult(
            feasible=None,
            conditions=condition_snapshot,
            reasoning="path-condition query incomplete: " + detail,
            error=detail,
        )


def check_flow_trace_feasibility(
    trace: dict[str, Any],
    *,
    profile: str | None = None,
) -> FeasibilityResult:
    """Check feasibility of a single flow trace's path conditions."""
    try:
        conditions = _extract_conditions_from_flow_trace(trace)
    except (ValueError, TypeError) as exc:
        return FeasibilityResult(
            feasible=None, reasoning="invalid path-condition metadata", error=str(exc),
        )
    if not conditions:
        return FeasibilityResult(
            feasible=None,
            reasoning="no path conditions in trace",
        )
    return check_path_feasibility(conditions, profile=profile)
