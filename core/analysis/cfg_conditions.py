"""Structured edge conditions for CFG analysis (PR2).

ControlCondition captures the guard expression on a CFG edge.
extract_conditions_from_cfg() walks an existing PythonCFG or CPPCFG
and produces ConditionEdge records for every conditional branch.
"""

from __future__ import annotations

import ast
import re
import warnings
from dataclasses import dataclass
from typing import Any


_IDENT_RE = re.compile(r"\b([a-zA-Z_]\w*(?:->[a-zA-Z_]\w*)*(?:\.[a-zA-Z_]\w*)*)\b")


@dataclass(frozen=True)
class ControlCondition:
    """A guard expression on a CFG edge."""

    text: str
    references: frozenset[str]
    smt_parseable: bool = False
    polarity: bool = True

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "text": self.text,
            "references": sorted(self.references),
        }
        if self.smt_parseable:
            d["smt_parseable"] = True
        if not self.polarity:
            d["polarity"] = False
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ControlCondition:
        return cls(
            text=data["text"],
            references=frozenset(data.get("references", [])),
            smt_parseable=data.get("smt_parseable", False),
            polarity=data.get("polarity", True),
        )

    def negated(self) -> ControlCondition:
        return ControlCondition(
            text=self.text,
            references=self.references,
            smt_parseable=self.smt_parseable,
            polarity=not self.polarity,
        )


@dataclass(frozen=True)
class ConditionEdge:
    """A CFG edge carrying an optional condition."""

    src_line: int
    dst_line: int
    condition: ControlCondition | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "src_line": self.src_line,
            "dst_line": self.dst_line,
        }
        if self.condition is not None:
            d["condition"] = self.condition.to_dict()
        return d


def extract_references(text: str) -> frozenset[str]:
    """Extract variable/field references from a condition expression."""
    keywords = frozenset({
        "if", "else", "elif", "while", "for", "return", "not", "and",
        "or", "in", "is", "None", "True", "False", "NULL", "null",
        "sizeof", "typeof", "void", "int", "char", "long", "unsigned",
        "signed", "short", "double", "float", "const", "struct",
    })
    # Literal and comment text is not a variable reference. Python CFG
    # producers retain exact condition fragments, including multiline
    # fragments whose surrounding parentheses are outside the AST span.
    # Other expressions keep the existing cross-language heuristic.
    if any(mark in text for mark in ("'", '"', "#")):
        try:
            # Parsing target text must not echo source-bearing diagnostics.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                expression = ast.parse("(" + text + "\n)", mode="eval")
        except (SyntaxError, ValueError, RecursionError):
            pass
        else:
            nodes = list(ast.walk(expression))
            # Keep the existing dotted-token + root shape, without adding
            # intermediate attributes that were never separate tokens.
            intermediate = {
                id(node.value) for node in nodes
                if isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Attribute)
            }
            expression_refs: set[str] = set()
            for node in nodes:
                if isinstance(node, ast.Name) and node.id not in keywords:
                    expression_refs.add(node.id)
                elif isinstance(node, ast.Attribute) and id(node) not in intermediate:
                    parts = []
                    attribute_base: ast.expr = node
                    while isinstance(attribute_base, ast.Attribute):
                        parts.append(attribute_base.attr)
                        attribute_base = attribute_base.value
                    if isinstance(attribute_base, ast.Name):
                        expression_refs.add(".".join([attribute_base.id, *reversed(parts)]))
            return frozenset(expression_refs)
    refs: set[str] = set()
    for m in _IDENT_RE.finditer(text):
        name = m.group(1)
        if name in keywords or name.isdigit():
            continue
        refs.add(name)
        # A field/method access constrains its BASE variable too:
        # ``user_input.isalnum()`` guards ``user_input``, and guard
        # classifiers match on the queried variable name — without the
        # base, dotted/arrow conditions constrain nothing.
        base = re.split(r"->|\.", name, maxsplit=1)[0]
        if base != name and base not in keywords:
            refs.add(base)
    return frozenset(refs)


# ``For`` labels from the C/C++ builder carry a BARE condition
# ("for x < n" — the tree-sitter condition field excludes parens,
# unlike if/while whose condition node includes them), so the paren
# form alone never extracted a C for-loop guard.
_CONDITION_LABEL_RE = re.compile(
    r"^(?:If|While|ElIf|For)(?:\s*\((.+)\)|\s+(\S.*))$",
    re.IGNORECASE,
)

_SMT_PARSEABLE_OPS = frozenset({"<", ">", "<=", ">=", "==", "!=", "+", "-", "*", "/"})


def _is_smt_parseable(text: str) -> bool:
    """Heuristic: condition is SMT-parseable if it contains only
    arithmetic comparisons and identifiers."""
    return any(op in text for op in _SMT_PARSEABLE_OPS)


def _native_branch_edges(cfg, branch_guards) -> list[ConditionEdge]:
    """Project producer facts onto source lines for legacy model consumers.

    Structural proof consumers use branch node identities directly; this
    line-based projection remains a diagnostic/model interface.
    """
    facts = {fact.branch: fact for fact in branch_guards}
    edges: list[ConditionEdge] = []
    for node in cfg.nodes():
        if node.lineno < 0:
            continue
        for successor in cfg.successors(node):
            fact = facts.get(successor)
            condition = None if fact is None else ControlCondition(
                text=fact.condition, references=extract_references(fact.condition),
                smt_parseable=_is_smt_parseable(fact.condition), polarity=fact.polarity,
            )
            pending = [successor]
            seen = set()
            while pending:
                target = pending.pop()
                if target in seen:
                    continue
                seen.add(target)
                if target.lineno >= 0:
                    edges.append(ConditionEdge(node.lineno, target.lineno, condition))
                else:
                    pending.extend(cfg.successors(target))
    return edges


def extract_conditions_from_cfg(cfg) -> list[ConditionEdge]:
    """Walk an existing PythonCFG or CPPCFG and produce ConditionEdge records.

    For each conditional node (If/While/ElIf), creates edges to
    successors with the appropriate polarity. Non-conditional edges
    get condition=None.
    """
    branch_guards = getattr(cfg, "branch_guards", None)
    if branch_guards is not None:
        return _native_branch_edges(cfg, branch_guards)
    edges: list[ConditionEdge] = []

    for node in cfg.nodes():
        successors = list(cfg.successors(node))
        m = _CONDITION_LABEL_RE.match(node.label.strip())

        if m and len(successors) >= 2:
            cond_text = (m.group(1) or m.group(2) or "").strip()
            refs = extract_references(cond_text)
            smt = _is_smt_parseable(cond_text)

            true_cond = ControlCondition(
                text=cond_text, references=refs,
                smt_parseable=smt, polarity=True,
            )
            false_cond = true_cond.negated()

            # Determine true/false successor.  CFG builders link the
            # then-body first (closest line to the condition node) and
            # the else/fallthrough second.  Verify by line proximity;
            # if the second successor is closer, swap. Same-line
            # successors never justify a swap: the Python builder's
            # while/for exit JOIN carries the header's own lineno
            # (distance 0), so the proximity test would hand the
            # TRUE-polarity edge to the loop EXIT and the negated
            # edge to the body — inverted for every Python loop.
            true_succ, false_succ = successors[0], successors[1]
            d_false = abs(false_succ.lineno - node.lineno)
            d_true = abs(true_succ.lineno - node.lineno)
            if d_false < d_true and false_succ.lineno != node.lineno:
                true_succ, false_succ = false_succ, true_succ

            edges.append(ConditionEdge(
                src_line=node.lineno,
                dst_line=true_succ.lineno,
                condition=true_cond,
            ))
            edges.append(ConditionEdge(
                src_line=node.lineno,
                dst_line=false_succ.lineno,
                condition=false_cond,
            ))
            edges.extend(ConditionEdge(
                    src_line=node.lineno,
                    dst_line=succ.lineno,
                ) for succ in successors[2:])
        else:
            edges.extend(ConditionEdge(
                    src_line=node.lineno,
                    dst_line=succ.lineno,
                ) for succ in successors)

    return edges
