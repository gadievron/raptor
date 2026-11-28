"""Census: fixed bare-print lanes stay routed through the sanitisers.

A coherent class of ``print()`` / ``sys.stderr.write()`` sites used to
interpolate target-/tool-/LLM-derived text raw, bypassing the
``core.security.log_sanitisation`` contract (OSC 52 clipboard writes,
CSI screen rewrites, output spoofing). Each entry below names a file
and the tainted expressions its terminal-output calls may only emit
through an approved sanitiser. The check is structural (AST) because
most of these lanes need a live scanner/provider to exercise
end-to-end; behavioural companions live next to the tractable lanes
(progress exit banner, codeql CLI mains, raptor-binary error lanes).
"""
from __future__ import annotations

import ast
from collections.abc import Callable
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]

# Approved scrubbers (and their in-file aliases).
_SANITISERS = frozenset({
    "sanitise_for_terminal",
    "sanitise_exception_message",
    "sanitise_excerpt",
    "escape_nonprintable",
    "_sft",
    "_scrub",
})

Predicate = Callable[[ast.AST], bool]


def _names(*wanted: str) -> Predicate:
    names = frozenset(wanted)

    def predicate(node: ast.AST) -> bool:
        return isinstance(node, ast.Name) and node.id in names
    return predicate


def _attrs(*wanted: str) -> Predicate:
    attrs = frozenset(wanted)

    def predicate(node: ast.AST) -> bool:
        return isinstance(node, ast.Attribute) and node.attr in attrs
    return predicate


def _attrs_on(receiver: str, *wanted: str) -> Predicate:
    """``<receiver>.<attr>`` only — attribute names alone collide with
    unrelated trusted objects (``args.model`` is operator argv)."""
    attrs = frozenset(wanted)

    def predicate(node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Attribute)
            and node.attr in attrs
            and isinstance(node.value, ast.Name)
            and node.value.id == receiver
        )
    return predicate


def _get_calls_on(*receivers: str) -> Predicate:
    """``<receiver>.get(...)`` — raw SARIF dict field reads."""
    names = frozenset(receivers)

    def predicate(node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in names
        )
    return predicate


def _any_of(*predicates: Predicate) -> Predicate:
    def predicate(node: ast.AST) -> bool:
        return any(p(node) for p in predicates)
    return predicate


# file (repo-relative) -> tainted-expression predicate. Every print /
# sys.stderr.write argument in that file containing a matching
# expression must wrap it in one of _SANITISERS.
_CASES: dict[str, Predicate] = {
    "core/progress/__init__.py": _names("exc_repr"),
    "raptor_codeql.py": _names("e"),
    "raptor_fuzzing.py": _names("e", "value"),
    "libexec/raptor-run-sandboxed": _names("msg"),
    "libexec/raptor-llm-ask": _attrs_on("response", "model", "provider", "content"),
    "libexec/raptor-detect-libraries": _names("ident", "path"),
    "packages/binary_analysis/cli.py": _names("e", "exc"),
    "packages/checker_synthesis/cve_bridge.py": _names("exc"),
    "packages/codeql/query_runner.py": _names("error"),
    "packages/codeql/database_manager.py": _names("error"),
    "packages/codeql/dataflow_validator.py": _any_of(
        _get_calls_on("finding"), _names("message_text")),
    "packages/codeql/autonomous_analyzer.py": _get_calls_on("result"),
    "packages/codeql/language_detector.py": _attrs(
        "extensions_found", "build_files_found"),
}


def _terminal_calls(tree: ast.AST):
    """Yield print(...) and sys.std{out,err}.write(...) calls."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id == "print":
            yield node
        elif (
            isinstance(func, ast.Attribute)
            and func.attr == "write"
            and isinstance(func.value, ast.Attribute)
            and func.value.attr in {"stdout", "stderr"}
            and isinstance(func.value.value, ast.Name)
            and func.value.value.id == "sys"
        ):
            yield node


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return None


# Calls that render a tainted operand into inherently inert text:
# ``type(exc).__name__`` yields a class name, ``bool``/``len`` yield
# literals — none can carry attacker bytes.
_INERT_RENDERERS = frozenset({"type", "bool", "len"})


def _unsanitised_hits(node: ast.AST, tainted: Predicate) -> list[ast.AST]:
    """Tainted sub-expressions of ``node`` not under a sanitiser call."""
    if isinstance(node, ast.Call):
        name = _call_name(node)
        if name in _SANITISERS or name in _INERT_RENDERERS:
            return []
    hits = [node] if tainted(node) else []
    for child in ast.iter_child_nodes(node):
        hits.extend(_unsanitised_hits(child, tainted))
    return hits


@pytest.mark.parametrize("rel_path", sorted(_CASES))
def test_terminal_lanes_stay_scrubbed(rel_path: str) -> None:
    source_path = REPO_ROOT / rel_path
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    tainted = _CASES[rel_path]
    offenders: list[str] = []
    for call in _terminal_calls(tree):
        for arg in call.args:
            if _unsanitised_hits(arg, tainted):
                offenders.append(f"{rel_path}:{call.lineno}")
    assert not offenders, (
        "tainted expression reaches the terminal without a "
        f"log_sanitisation scrub at: {offenders}"
    )


@pytest.mark.parametrize("rel_path", [
    "libexec/raptor-detect-libraries",
])
def test_json_dump_lanes_force_ascii(rel_path: str) -> None:
    """Bare ``json.dump`` passes C1 controls raw — the structured lanes
    that serialise scanned-repo-derived strings must set
    ``ensure_ascii=True``."""
    tree = ast.parse((REPO_ROOT / rel_path).read_text(encoding="utf-8"))
    offenders = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in {"dump", "dumps"}
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "json"):
            continue
        kwargs = {kw.arg for kw in node.keywords}
        if "ensure_ascii" not in kwargs:
            offenders.append(f"{rel_path}:{node.lineno}")
    assert not offenders, f"json.dump without ensure_ascii at: {offenders}"
