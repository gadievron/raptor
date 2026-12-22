"""Per-file call-graph extraction.

Companion to :mod:`core.inventory.extractors`, which captures
function *definitions*. This module captures the data needed to
answer "is qualified function ``X.Y.Z`` actually called from this
project?":

  * **Import map** — for each imported name available in the file's
    namespace, the dotted target it resolves to. ``import requests``
    → ``{"requests": "requests"}``. ``import os.path as p`` →
    ``{"p": "os.path"}``. ``from requests.utils import
    extract_zipped_paths as ezp`` → ``{"ezp":
    "requests.utils.extract_zipped_paths"}``.

  * **Call sites** — every call expression in the file, recorded as
    the attribute chain of the callee (``foo.bar.baz()`` →
    ``["foo", "bar", "baz"]``), plus the line and the enclosing
    function name. We don't record arguments or the call's value;
    the resolver only needs "did this name get called".

  * **Indirection flags** — set bits indicating the file does
    something the static analysis can't follow:
      * Python: ``getattr(mod, "name")``, ``importlib.import_module``,
        ``__import__``, wildcard ``from x import *``.
      * JavaScript / TypeScript: dynamic ``import(<var>)``,
        ``require(<var>)``, bracket dispatch ``obj[<var>](...)``,
        ``eval`` / ``new Function(...)``.
      * Go: dot import ``. "pkg"`` (analog of wildcard),
        ``reflect`` package usage (any reflective dispatch).
      * Java: wildcard imports ``import x.*``, ``Class.forName``
        / ``Method.invoke`` reflective dispatch.

Indirection flags are file-scoped (not per-call) because once any
of them is present, every NOT_CALLED claim about that file becomes
UNCERTAIN. Tracking per-call would let the resolver narrow the
uncertainty, but the resolver consumers (SCA reachability, codeql
pre-filter) treat UNCERTAIN as "don't downgrade severity" anyway —
finer granularity buys nothing.

Pure-AST. We never import / require / eval the target, never look
at any filesystem outside the source tree. String-shape only.

Languages today: Python (stdlib ``ast``) plus thirteen
tree-sitter-driven extractors (JS/TS, Go, Java, Rust, Ruby, C#,
PHP, C, C++, Lua, Scala, Kotlin, Swift — each gracefully empty
when its grammar isn't installed). The resolver in
:mod:`core.analysis.reachability` is language-agnostic.
"""

from __future__ import annotations

import ast
import builtins
import hashlib
import io
import logging
from collections import defaultdict
import sys
import warnings
import unicodedata
from dataclasses import dataclass, field
from typing import Any, ClassVar
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable

    from tree_sitter import Node

from core.inventory import _ts_cache
from core.source import read_bytes_capped

logger = logging.getLogger(__name__)


# Grammar-import and Parser caching live in core.inventory._ts_cache,
# SHARED with extractors.py (one failure-caching importer — see that
# module for the fork-pool deadlock rationale — and one per-thread
# Parser cache with disjoint key spaces). The thin wrappers below are
# this module's stable call/monkeypatch seams.


def _import_grammar(module_name: str):
    """Import a tree-sitter grammar module, caching success AND
    failure (shared cache — core.inventory._ts_cache.import_grammar).
    Returns the module or ``None`` when not installed."""
    return _ts_cache.import_grammar(module_name)


def _get_ts_parser(language_fn: Any) -> Any:
    """Return a per-thread cached tree-sitter Parser for *language_fn*
    (shared cache, keyed by grammar-function identity — ints, so it
    cannot collide with extractors' language-name keys).

    Raises ``ImportError`` if ``tree_sitter`` itself isn't installed.
    """
    def _make_language() -> Any:
        from tree_sitter import Language
        return Language(language_fn())

    return _ts_cache.cached_parser(id(language_fn), _make_language)


def _ts_tree(content: str, grammar_module: str, label: str,
             pre_parsed: Any = None) -> Any:
    """Return a tree-sitter Tree for *content*, or ``None``.

    ``pre_parsed`` is a tree the caller already holds for this exact
    text, parsed with the grammar ``grammar_module`` provides — the
    inventory builder threads the tree from ``extract_items`` through
    so each file is tree-sitter-parsed once per build instead of once
    by the extractors and again here (the walkers only read
    ``root_node``, so a tree from either module's Parser is
    interchangeable). When ``pre_parsed`` is ``None`` the grammar is
    imported and the text parsed here; ``None`` comes back when the
    grammar isn't installed or the parse fails (callers degrade to an
    empty :class:`FileCallGraph`).
    """
    if pre_parsed is not None:
        return pre_parsed
    mod = _import_grammar(grammar_module)
    if mod is None:
        return None
    try:
        parser = _get_ts_parser(mod.language)
        return parser.parse(content.encode("utf-8", errors="replace"))
    except Exception as e:                          # noqa: BLE001
        logger.debug("call_graph: %s parse failed (%s)", label, e)
        return None


# Indirection-flag values. Strings (not enum) so they round-trip
# through JSON cleanly without a from_dict shim.
INDIRECTION_GETATTR = "getattr"
# Distinct from ``getattr``: the second argument is NOT a string Constant,
# so the resolver can't narrow to a specific tail name. This is the truly
# opaque case and earns blanket masking for any target name in the file's
# reverse closure. ``getattr`` (with a literal-string arg) populates
# ``getattr_targets`` and the resolver only taints THAT specific name —
# unrelated targets in the same file aren't tainted.
INDIRECTION_GETATTR_OPAQUE = "getattr_opaque"
INDIRECTION_IMPORTLIB = "importlib"
INDIRECTION_WILDCARD_IMPORT = "wildcard_import"
INDIRECTION_DUNDER_IMPORT = "dunder_import"     # __import__("x.y")
# JavaScript / TypeScript flags. The resolver's masking logic
# treats them the same as the Python flags: any present →
# UNCERTAIN for queries against names this file mentions.
INDIRECTION_DYNAMIC_IMPORT = "dynamic_import"   # JS import(<var>) / require(<var>)

# Cap on harvested value chains per module-scope dispatch-table dict
# literal. Higher captures machine-generated mega-registries exactly
# but lets one hostile file inflate every inventory record (and every
# downstream graph's fan-out) with tens of thousands of chains; lower
# keeps records small but silently drops real handlers from big
# hand-written tables, losing edges a graph consumer could have
# originated from. 64 covers every hand-written table observed in
# real projects; a table that overflows keeps its first 64 values —
# still an over-approximation SOURCE, never absence evidence.
_DISPATCH_TABLE_VALUE_CAP = 64
INDIRECTION_BRACKET_DISPATCH = "bracket_dispatch"  # JS obj[<var>](...) / Py HANDLERS[k]()
INDIRECTION_INCOMPLETE_PARSE = "incomplete_parse"  # Missing/recovered parse cannot prove absence.
INDIRECTION_UNRESOLVED_CALL = "unresolved_call"  # Observed Go call lacks exact identity.
INDIRECTION_MACRO_EXPANSION = "macro_expansion"  # Rust token trees do not expose expanded calls.

_UNRESOLVED_CALL_CAP = 2000
INDIRECTION_EVAL = "eval"                        # JS eval / new Function

# --- argument-fact caps ----------------------------------------------------
# Bounds on the literal-argument facts harvested per call expression
# (decorator calls, module-scope constructor assignments, and
# string+ref-shaped call sites). Each cap trades fact completeness on
# generated / hostile code against inventory size on every file.

# Longest literal string recorded as an argument fact. Higher keeps
# giant hand-written patterns (very long regex URL patterns) usable
# by consumers; lower stops one embedded blob (a base64 constant
# passed positionally) from inflating every record it appears in.
# Over-cap literals are treated as NON-literal — the consumer sees an
# argument position with no usable literal and degrades exactly as it
# does for a computed value.
_ARG_STRING_CAP = 1024

# Positional / keyword argument positions examined per call. Higher
# covers machine-generated mega-signatures; lower bounds per-call
# work and record size. Real registration APIs take < 10 arguments.
_ARG_POSITIONAL_CAP = 32
_ARG_KEYWORD_CAP = 32

# Elements recorded from a list/tuple keyword literal (e.g.
# ``methods=["GET", "POST"]``). Higher keeps huge literal lists
# whole; lower keeps one generated list from dominating the record.
# The first N are kept — an over-approximation SOURCE for consumers,
# never absence evidence.
_ARG_LIST_CAP = 16

# Module-scope constructor assignments recorded per file. Higher
# keeps every object of a machine-generated module; lower stops a
# hostile file from minting thousands of records. Real modules bind
# a handful of framework objects. First N kept; later assignments to
# an ALREADY-recorded name still overwrite (runtime order).
_CONSTRUCTED_OBJECT_CAP = 256

# String+ref call sites recorded per file. Higher keeps every
# registration of a giant generated URL table in one file; lower
# bounds record growth on log-heavy files (a literal message plus an
# identifier argument matches the shape too). 2000 covers the
# largest hand-written URL modules observed; the first N are kept —
# an over-approximation SOURCE for consumers, never absence evidence.
_STRING_REF_CALL_CAP = 2000


@dataclass(slots=True)
class CallArgumentFacts:
    """Literal / reference argument facts for ONE call expression.

    Captures only what a static consumer can act on: literal string
    arguments (by position or keyword), literal string-list keywords,
    and name/attribute-chain arguments (function references). A
    position present in ``arg_count`` but absent from every fact list
    was something else — a computed value, a non-string literal, a
    lambda — and consumers must treat it as dynamic.

      * ``arg_count`` — total positional argument count (including
        unrecorded ones), so "position 0 has no literal" is
        distinguishable from "there was no argument".
      * ``string_args`` — ``(position, literal)`` for positional
        string constants.
      * ``ref_args`` — ``(position, chain)`` for positional
        name/attribute chains (``views.detail`` → ``["views",
        "detail"]``).
      * ``call_ref_args`` — ``(position, chain)`` for positional
        CALL arguments whose callee has a chain
        (``views.MyView.as_view()`` → ``["views", "MyView",
        "as_view"]``).
      * ``kw_strings`` / ``kw_string_lists`` / ``kw_refs`` /
        ``kw_call_refs`` — the keyword-argument counterparts
        (``methods=["GET"]`` → ``kw_string_lists``;
        ``view_func=handler`` → ``kw_refs``;
        ``view_func=V.as_view()`` → ``kw_call_refs``).

    All strings and containers are bounded by the ``_ARG_*`` caps
    above.
    """
    arg_count: int = 0
    string_args: list[tuple[int, str]] = field(default_factory=list)
    ref_args: list[tuple[int, list[str]]] = field(default_factory=list)
    call_ref_args: list[tuple[int, list[str]]] = field(default_factory=list)
    kw_strings: dict[str, str] = field(default_factory=dict)
    kw_string_lists: dict[str, list[str]] = field(default_factory=dict)
    kw_refs: dict[str, list[str]] = field(default_factory=dict)
    kw_call_refs: dict[str, list[str]] = field(default_factory=dict)

    def has_ref(self) -> bool:
        """True when any argument is function-reference shaped."""
        return bool(self.ref_args or self.call_ref_args
                    or self.kw_refs or self.kw_call_refs)

    def to_dict(self) -> dict:
        """Serialise, omitting empty fact lists (most calls have a
        couple of facts at most; empty keys would dominate)."""
        out: dict = {"arg_count": self.arg_count}
        if self.string_args:
            out["string_args"] = [[p, s] for p, s in self.string_args]
        if self.ref_args:
            out["ref_args"] = [[p, list(ch)] for p, ch in self.ref_args]
        if self.call_ref_args:
            out["call_ref_args"] = [
                [p, list(ch)] for p, ch in self.call_ref_args
            ]
        if self.kw_strings:
            out["kw_strings"] = dict(self.kw_strings)
        if self.kw_string_lists:
            out["kw_string_lists"] = {
                k: list(v) for k, v in self.kw_string_lists.items()
            }
        if self.kw_refs:
            out["kw_refs"] = {k: list(v) for k, v in self.kw_refs.items()}
        if self.kw_call_refs:
            out["kw_call_refs"] = {
                k: list(v) for k, v in self.kw_call_refs.items()
            }
        return out

    @classmethod
    def from_dict(cls, d: dict) -> CallArgumentFacts:
        def _pos_pairs(value: object) -> list[tuple[int, str]]:
            return [
                (int(e[0] or 0), str(e[1]))
                for e in (value if isinstance(value, list) else [])
                if isinstance(e, (list, tuple)) and len(e) >= 2
            ]

        def _pos_chains(value: object) -> list[tuple[int, list[str]]]:
            return [
                (int(e[0] or 0), [str(p) for p in e[1]])
                for e in (value if isinstance(value, list) else [])
                if isinstance(e, (list, tuple)) and len(e) >= 2
                and isinstance(e[1], (list, tuple))
            ]

        def _str_map(value: object) -> dict[str, str]:
            if not isinstance(value, dict):
                return {}
            return {str(k): str(v) for k, v in value.items()}

        def _chain_map(value: object) -> dict[str, list[str]]:
            if not isinstance(value, dict):
                return {}
            return {
                str(k): [str(p) for p in v]
                for k, v in value.items()
                if isinstance(v, (list, tuple))
            }

        return cls(
            arg_count=int(d.get("arg_count") or 0),
            string_args=_pos_pairs(d.get("string_args")),
            ref_args=_pos_chains(d.get("ref_args")),
            call_ref_args=_pos_chains(d.get("call_ref_args")),
            kw_strings=_str_map(d.get("kw_strings")),
            kw_string_lists=_chain_map(d.get("kw_string_lists")),
            kw_refs=_chain_map(d.get("kw_refs")),
            kw_call_refs=_chain_map(d.get("kw_call_refs")),
        )


@dataclass(slots=True)
class StringRefCall:
    """One call site whose first positional argument is a literal
    string AND that passes at least one function-reference-shaped
    argument — the structural fingerprint of name→handler
    registration APIs (URL confs, ``add_url_rule``-style route
    registration, CLI subcommand tables). Framework-agnostic: the
    extractor records the SHAPE; classifying a site as an actual
    registration is the consumer's join against the file's imports.

    ``chain`` is the callee chain (``path(...)`` → ``["path"]``;
    ``app.add_url_rule(...)`` → ``["app", "add_url_rule"]``).
    """
    line: int
    chain: list[str]
    caller: str | None = None
    args: CallArgumentFacts = field(default_factory=CallArgumentFacts)


@dataclass(slots=True)
class ConstructedObject:
    """One module-scope ``NAME = Chain(...)`` constructor assignment.

    Records which callable a module-level name was bound to
    (``app = Flask(__name__)`` → chain ``["Flask"]``) plus the
    constructor call's literal-argument facts (``APIRouter(
    prefix="/v1")`` keeps the prefix). Consumers join the chain
    against the file's import map to type the object — the
    receiver-binding step instance-bound decorator registrars need
    (``@app.route`` resolves only if ``app``'s construction is
    known). Module scope matches ``dispatch_tables``: the binding
    exists at import time.
    """
    chain: list[str]
    line: int
    args: CallArgumentFacts = field(default_factory=CallArgumentFacts)


@dataclass(slots=True)
class CallSite:
    """One call expression in a file.

    ``chain`` is the attribute chain of the callee. ``foo.bar.baz()``
    → ``["foo", "bar", "baz"]``. Plain function call ``f()`` →
    ``["f"]``. Calls with non-name callees (e.g. ``(lambda x: x)()``,
    ``f()()``, ``arr[0]()``) are NOT emitted — we have no qualified
    name to match against.

    ``caller`` is the name of the lexically-enclosing function /
    method, or ``None`` for module-level calls. The resolver doesn't
    use this today, but it's cheap to capture and useful for future
    "transitively reachable from entry-point X" queries.

    ``receiver_class`` is a lexical class-owner hint on a length-2
    conventional receiver call, not an attestation of runtime receiver
    identity. Python also sets it for a fresh, stable named parameter;
    package resolution then requires ``receiver_parameter`` and its matched
    source row. A legacy hint alone does not establish that new binding.
    Module-level, unknown receiver and longer attribute chains omit it.

    ``receiver_parameter`` is optional positive Python source evidence for a
    stable first positional parameter of a direct undecorated regular method.
    It is default-omitted and requires the matched empty scoped-name row and
    receipt; neither a legacy class hint nor an empty row alone is evidence.

    ``receiver_unbound`` is negative Python source evidence: the conventional
    receiver or selected method slot has a visible write, its lexical
    ownership is unproved, or declared parameter facts are malformed.
    True prevents a package consumer
    from borrowing the enclosing class as the callee; it never infers a new
    receiver type. Go also uses this negative fact for a selector whose
    root has a visible lexical non-package binding, or whose bounded binding
    scan is incomplete. Raw chains remain observations, not import identity.
    JavaScript/TypeScript also use this negative fact for a bare or selector
    call rooted in a formal value binding, or an incomplete bounded formal
    scan. It prevents proving a global/imported identity, not a call itself.
    False/absent preserves legacy observation semantics; absence on old cached
    graphs does not prove that these lexical binding scans ran.

    ``argument_identifiers`` is the list of bare-identifier
    arguments at this call site. For ``http.HandleFunc("/x",
    handler)`` the list is ``["handler"]``; for ``app.use(mw1,
    mw2)`` it is ``["mw1", "mw2"]``; for ``f("string", 42)`` it
    is ``[]``. Used by the reachability resolver to detect
    function-as-argument registration (Express / Fastify / Koa /
    net/http / gin / echo route handlers) — a function passed as
    an argument to a recognised registration method is callable
    via that framework's runtime dispatch even though no static
    call site invokes it directly. Populated by extractors that
    bother — empty list when the extractor hasn't been taught to
    record arguments (backwards-compatible default).

    ``receiver_type`` is the DECLARED type of the call's receiver when
    the chain is a length-2 instance call (``recv.m()``) and ``recv`` is
    a simple identifier whose declared type is resolvable in scope — a
    method parameter, a local variable, or a field of the enclosing
    class. ``Handler h = ...; h.handle()`` → ``"Handler"``. The simple
    (unqualified) type name is stored, generics/arrays stripped to their
    base. Used by the reachability resolver's typed-dispatch resolution
    (Tier 2) to bind ``recv.m()`` to the implementors in ``recv``'s
    declared-type hierarchy instead of every same-name override. ``None``
    when the receiver type isn't statically resolvable (chained call,
    ``var`` without an explicit type, generic type variable, etc.) — the
    resolver then falls back to the type-free CHA over-approximation.
    """
    line: int
    chain: list[str]
    caller: str | None = None
    receiver_class: str | None = None
    argument_identifiers: list[str] = field(default_factory=list)
    receiver_type: str | None = None
    start_byte: int | None = field(default=None, kw_only=True)
    end_byte: int | None = field(default=None, kw_only=True)
    scope_id: str | None = field(default=None, kw_only=True)
    caller_definition_id: str | None = field(default=None, kw_only=True)
    lookup_complete: bool = field(default=False, kw_only=True)
    absolute: bool = field(default=False, kw_only=True)
    lookup_mode: str = field(default="unknown", kw_only=True)
    caller_status: str = field(default="legacy", kw_only=True)
    callee_status: str = field(default="known", kw_only=True)
    receiver_unbound: bool = False
    receiver_parameter: str | None = None
    go_local_function_target: dict | None = field(default=None, kw_only=True)


def _normalise_go_local_function_target(value):
    """Bounded optional captured-source fact; never infer a missing old fact."""
    keys = {'schema', 'source_sha256', 'source_bytes', 'caller_id', 'target_id', 'target_name',
            'alias', 'alias_start', 'alias_end', 'call_start', 'call_end'}
    if type(value) is not dict or set(value) != keys or type(value['schema']) is not int or value['schema'] != 1:
        return None
    for key in ('source_sha256', 'caller_id', 'target_id'):
        text = value[key]
        if type(text) is not str or len(text) != 64 or any(c not in '0123456789abcdef' for c in text):
            return None
    for key in ('target_name', 'alias'):
        text = value[key]
        if (type(text) is not str or not 1 <= len(text) <= 64
                or not text.isascii() or not text.isidentifier() or text == '_'):
            return None
    if type(value['source_bytes']) is not int or not 1 <= value['source_bytes'] <= 65536:
        return None
    for key in ('alias_start', 'alias_end', 'call_start', 'call_end'):
        if type(value[key]) is not int or not 0 <= value[key] <= 65536:
            return None
    if not value['alias_start'] < value['alias_end'] <= value['call_start'] < value['call_end'] <= value['source_bytes']:
        return None
    return dict(value)


@dataclass(slots=True)
class DecoratedFunction:
    """One ``def`` (sync or async) that carries one or more
    decorators. Methods of classes are tracked the same way —
    the reachability resolver doesn't differentiate framework-
    decorated module-level functions from framework-decorated
    methods when surfacing framework-callable entry points.

    ``decorators`` is a list of attribute chains, one per
    ``@decorator`` line. ``@functools.cache`` →
    ``[["functools", "cache"]]``. ``@app.route("/x")`` →
    ``[["app", "route"]]``. Decorators whose NAME isn't a plain
    name/attribute chain (e.g. ``@make_deco()(...)`` — the
    decorator is a call result) are NOT recorded — we have no
    qualified name to match.

    ``decorator_args`` is index-aligned with ``decorators``: the
    :class:`CallArgumentFacts` of a decorator that is a CALL
    (``@app.route("/x", methods=["GET"])``), or ``None`` for a
    bare decorator (``@staticmethod``). The distinction matters
    to registration consumers: a bare framework decorator and a
    zero-argument call are different registration shapes.
    """
    name: str
    line: int
    decorators: list[list[str]] = field(default_factory=list)
    decorator_args: list[CallArgumentFacts | None] = field(
        default_factory=list,
    )


@dataclass(slots=True)
class UnresolvedCallSite:
    """An observed call whose identity cannot produce a named graph edge.

    Unknown caller is distinct from module scope (caller=None, unknown=False).
    Safe known chain/caller components remain advisory context, not edges.
    """
    line: int
    caller: str | None
    caller_unknown: bool
    chain: list[str]
    reasons: list[str]


@dataclass(slots=True)
class ClassDef:
    """One ``class`` definition in a file.

    ``bases`` is the raw base-name list as it appears in the source
    (``class B(A, mixins.M)`` → ``["A", "mixins.M"]``). The
    reachability resolver tries to resolve each base against
    same-file class names for narrowing; unresolved bases (imported
    classes, dynamic bases) signal "don't narrow" — stay over-
    inclusive rather than drop a real caller.

    ``methods`` lists the methods defined at depth 1 inside the
    class body — i.e. methods of the class itself, not methods of
    nested classes. Each entry is ``(method_name, line)``.

    ``nested`` is True when this class is itself nested inside
    another class or function. The resolver currently treats nested
    classes as opaque — same as no class context.
    """
    name: str
    line: int
    bases: list[str] = field(default_factory=list)
    methods: list[tuple[str, int]] = field(default_factory=list)
    nested: bool = False


@dataclass(slots=True)
class IncludeEdge:
    """One structured include/require edge (PHP walker only today).

    ``shape`` is the census classification from
    :func:`core.inventory.script_handler.classify_include_argument` —
    a syntactic class, never a resolution verdict (constant prefixes
    resolve per entry, not per statement). ``target`` is populated
    only for pure-literal edges anchorable relative to the including
    file (builder-side; the walker itself has no file path).
    ``conditional`` is True when ANY enclosing construct at any depth
    is a branch/loop/try/ternary or the right operand of a logical
    operator — conservative in the guarantee direction by
    construction. ``span_hash`` is SHA-256[:12] of the include
    expression's source text (staleness key).
    """

    line: int
    keyword: str
    raw: str
    shape: str
    const_name: str | None = None
    literal_tail: str | None = None
    literal_stem: str | None = None
    target: str | None = None
    candidates: list[str] = field(default_factory=list)
    conditional: bool = False
    position: str = "file_scope"
    enclosing_function: str | None = None
    span_hash: str = ""

    def to_dict(self) -> dict:
        out: dict = {
            "line": self.line,
            "keyword": self.keyword,
            "raw": self.raw,
            "shape": self.shape,
            "conditional": self.conditional,
            "position": self.position,
            "span_hash": self.span_hash,
        }
        # Optional fields omitted when unset — most edges carry only
        # a subset, and the checklist is size-sensitive.
        if self.const_name is not None:
            out["const_name"] = self.const_name
        if self.literal_tail is not None:
            out["literal_tail"] = self.literal_tail
        if self.literal_stem is not None:
            out["literal_stem"] = self.literal_stem
        if self.target is not None:
            out["target"] = self.target
        if self.candidates:
            out["candidates"] = list(self.candidates)
        if self.enclosing_function is not None:
            out["enclosing_function"] = self.enclosing_function
        return out

    @classmethod
    def from_dict(cls, d: dict) -> "IncludeEdge":
        """Checklist JSON is a run-dir artifact (attacker-writable
        shapes) — coerce types, never trust them."""

        def _s(v: object) -> str | None:
            return v if isinstance(v, str) else None

        return cls(
            line=int(d.get("line") or 0)
            if isinstance(d.get("line"), int) else 0,
            keyword=_s(d.get("keyword")) or "include",
            raw=_s(d.get("raw")) or "",
            shape=_s(d.get("shape")) or "dynamic",
            const_name=_s(d.get("const_name")),
            literal_tail=_s(d.get("literal_tail")),
            literal_stem=_s(d.get("literal_stem")),
            target=_s(d.get("target")),
            candidates=[c for c in (d.get("candidates") or [])
                        if isinstance(c, str)],
            conditional=bool(d.get("conditional", False)),
            position=_s(d.get("position")) or "file_scope",
            enclosing_function=_s(d.get("enclosing_function")),
            span_hash=_s(d.get("span_hash")) or "",
        )


@dataclass(slots=True)
class IncludeDefine:
    """One literal-named ``define('NAME', …)`` statement (PHP).

    The phase-1b per-entry environment walk consumes these in
    document order: unconditional file-scope defines seed/extend the
    entry's constant environment; ``fallback`` marks the
    ``if (!defined('NAME')) define('NAME', …)`` shape (a no-op under
    a carried binding, a binding supplier standalone). Records are
    captured completely at Layer 0 so the walk needs no re-parse.
    ``value`` is set only when the second argument is a single string
    literal — the only value class the walk propagates; anything else
    keeps ``value=None`` with the capped ``raw_value`` for honesty.
    """

    line: int
    name: str
    value: str | None = None
    raw_value: str | None = None
    conditional: bool = False
    fallback: bool = False
    position: str = "file_scope"

    def to_dict(self) -> dict:
        out: dict = {
            "line": self.line,
            "name": self.name,
            "conditional": self.conditional,
            "fallback": self.fallback,
            "position": self.position,
        }
        if self.value is not None:
            out["value"] = self.value
        if self.raw_value is not None:
            out["raw_value"] = self.raw_value
        return out

    @classmethod
    def from_dict(cls, d: dict) -> "IncludeDefine":
        def _s(v: object) -> str | None:
            return v if isinstance(v, str) else None

        return cls(
            line=int(d.get("line") or 0)
            if isinstance(d.get("line"), int) else 0,
            name=_s(d.get("name")) or "",
            value=_s(d.get("value")),
            raw_value=_s(d.get("raw_value")),
            conditional=bool(d.get("conditional", False)),
            fallback=bool(d.get("fallback", False)),
            position=_s(d.get("position")) or "file_scope",
        )


@dataclass
class FileCallGraph:
    """All call-graph data for one Python file.

    ``unresolved_calls`` retains observed Go calls that lack exact identity;
    their unknown caller is distinct from module scope. Old serialized graphs
    omit the additive field and deserialize to an empty list. Such old Go
    records are invalidated by the builder extraction-semantics fingerprint.

    ``getattr_targets`` records the literal string second-arguments
    seen in ``getattr(obj, "name")(...)`` calls. The resolver uses
    this to detect "the file is plausibly calling target_func via
    string dispatch" — a file that contains
    ``getattr(requests, 'get')`` is a confounder for queries about
    ``requests.get`` even if no static call chain has tail ``get``.

    ``dispatch_tables`` / ``subscript_calls`` / ``getattr_calls``
    (Python only today; other extractors leave them empty) carry the
    per-site facts behind the file-scoped indirection flags, so a
    graph assembler can turn the two common literal dynamic-dispatch
    idioms into explicit lower-confidence edges instead of a blanket
    "this file is uncertain" verdict:

      * ``dispatch_tables`` — module-scope ``NAME = {...}`` dict
        literals whose values are name / attribute chains
        (``HANDLERS = {"a": handle_a}`` → ``{"HANDLERS":
        [["handle_a"]]}``). Keys are not recorded — consumers
        over-approximate a ``NAME[k]()`` call as reaching every
        value, which is the sound direction for edge origination.
      * ``subscript_calls`` — call sites whose callee is a
        subscript with a name-chain root (``HANDLERS[k](...)`` →
        chain ``["HANDLERS"]``). These have no callee name so they
        are NOT in ``calls``; recording the root name lets a
        consumer join against ``dispatch_tables``.
      * ``getattr_calls`` — one ``(line, caller, attr_or_None)``
        triple per ``getattr(obj, ...)`` site. ``attr`` is the
        literal second argument when constant, ``None`` when
        opaque. Unlike the file-scoped ``getattr_targets`` set,
        each triple keeps the enclosing caller so an edge can be
        attributed to the function that dispatches.
    """
    imports: dict[str, str] = field(default_factory=dict)
    calls: list[CallSite] = field(default_factory=list)
    indirection: set[str] = field(default_factory=set)
    getattr_targets: set[str] = field(default_factory=set)
    classes: list[ClassDef] = field(default_factory=list)
    decorated_functions: list[DecoratedFunction] = field(default_factory=list)
    # Module/package/namespace declared inside this file. The
    # reachability resolver uses this to canonicalise cross-package
    # references into project-defined functions for languages where
    # the source file's package isn't derivable from the file path
    # alone — Go (``package <name>``), Java (``package com.foo;``),
    # Rust (``mod`` chains), C# (``namespace Foo.Bar``), PHP
    # (``namespace Foo\Bar``). For Python this stays ``None``: the
    # resolver derives the qualified name from the file path
    # heuristically. For JS/TS each file IS its module — also
    # path-derivable, so stays ``None``. For Ruby the
    # module/class nesting at file scope.
    package_name: str | None = None
    # Relative imports (Python ``from . import x`` /
    # ``from ..pkg import y``). Stored as
    # ``(level, module_or_empty, name, asname_or_None)`` quads. Not
    # resolved at extraction time — the package root depends on the
    # file's location in the inventory tree, which the per-file
    # extractor doesn't know. The resolver in
    # :mod:`core.analysis.reachability` consumes these to model
    # ``__init__.py`` re-exports.
    relative_imports: list[tuple[int, str, str, str | None]] = field(
        default_factory=list,
    )
    # Literal dynamic-dispatch facts — see the class docstring.
    # ``dispatch_tables``: table name → list of value chains.
    # ``subscript_calls``: CallSite records whose ``chain`` is the
    # SUBSCRIPT ROOT (the table being indexed), not a callee name.
    # ``getattr_calls``: (line, caller_or_None, attr_or_None) triples.
    dispatch_tables: dict[str, list[list[str]]] = field(default_factory=dict)
    # Closed one-hop Python alias observations; candidates, never source edges.
    function_aliases: dict[str, str] = field(default_factory=dict, kw_only=True)
    subscript_calls: list[CallSite] = field(default_factory=list)
    getattr_calls: list[tuple[int, str | None, str | None]] = field(
        default_factory=list,
    )
    # Registration-shape facts (Python only today; other extractors
    # leave them empty). ``constructed_objects`` binds module-level
    # names to their constructor chains so consumers can type
    # instance receivers (``@app.route`` needs ``app``'s
    # construction); ``string_ref_calls`` records the
    # literal-string-plus-function-reference call shape that
    # name→handler registration APIs share. Both serialise only
    # when non-empty.
    constructed_objects: dict[str, ConstructedObject] = field(
        default_factory=dict,
    )
    string_ref_calls: list[StringRefCall] = field(default_factory=list)
    # Structured include edges + define records (PHP walker only
    # today; the file-scoped INDIRECTION_DYNAMIC_IMPORT flag stays
    # for compatibility). ``includes_extracted`` marks that the
    # walker's include layer RAN — it gates serialization (so the
    # keys are present, even empty, exactly when extraction
    # happened) and lets the builder's SHA-reuse path distinguish
    # "no includes in this file" from "record predates the edge
    # layer / parse failed" for exact backfill.
    includes: list[IncludeEdge] = field(default_factory=list)
    defines: list[IncludeDefine] = field(default_factory=list)
    includes_extracted: bool = False
    includes_truncated: bool = False
    # Phase-1b walk inputs. ``parse_errors`` marks an ERROR-bearing
    # parse tree (recovery can re-parent statements, so this file's
    # conditional flags are never guarantee-grade). ``boundaries``
    # lists the file-scope straight-line boundary statements
    # (return/exit/die/goto/__halt_compiler) in document order,
    # capped with an ``overflow`` sentinel entry.
    parse_errors: bool = False
    boundaries: list[dict] = field(default_factory=list)
    # First file-scope direct-access guard, when present:
    # ``{"line": N, "constant": "IN_APP"}`` for
    # ``if (!defined('IN_APP')) die(...)`` /
    # ``defined('IN_APP') or exit`` shapes. Role evidence for the
    # include graph ("dual" is a query over includer-index +
    # this field, never a stored label).
    direct_access_guard: dict | None = None
    # Additive per-call lexical-import bindings. Raw legacy observations are
    # unchanged; only consumers supporting this sideband gain scoped identity.
    scoped_import_calls: list[dict] = field(default_factory=list, kw_only=True)
    scoped_import_loss: bool = field(default=False, kw_only=True)
    python_definitions: list[dict] | None = field(default=None, kw_only=True)
    python_private_methods: list[dict] | None = field(default=None, kw_only=True)
    scoped_import_receipt: dict | None = field(default=None, kw_only=True)

    # Appended: older positional FileCallGraph construction retains its order.
    unresolved_calls: list[UnresolvedCallSite] = field(default_factory=list)
    graph_quality_schema: int = field(default=0, kw_only=True)
    quality_losses: dict[str, int] = field(default_factory=dict, kw_only=True)
    unresolved_call_schema: int = field(default=0, kw_only=True)
    unresolved_call_observations: list[dict] = field(default_factory=list, kw_only=True)
    unresolved_calls_omitted: int = field(default=0, kw_only=True)
    unresolved_parse_incomplete: bool = field(default=False, kw_only=True)
    unresolved_source_sha256: str = field(default="", kw_only=True)
    excluded_regions: list[dict] = field(default_factory=list, kw_only=True)
    symbol_schema: int = field(default=0, kw_only=True)
    scopes: list[dict] = field(default_factory=list, kw_only=True)
    definitions: list[dict] = field(default_factory=list, kw_only=True)
    lookup_complete: bool = field(default=False, kw_only=True)

    def to_dict(self) -> dict:
        # Default-None fields (``caller``, ``receiver_class``) are
        # omitted from each call dict — they're set on a small minority
        # of CallSites (method calls + class-context calls) but the
        # baseline write emitted them on every call. Consumers all
        # use ``call.get("caller")`` / ``call.get("receiver_class")``
        # which returns None for missing keys, so the on-disk +
        # in-memory shape stays equivalent. Saves ~30% of the call
        # dict size on call-heavy files (~30k Grafana TS files ×
        # hundreds of calls/file → ~hundreds of MB peak RSS).
        #
        # String interning (``sys.intern``) on the small high-
        # cardinality tokens — import targets and chain tail names —
        # collapses thousands of copies of common strings like
        # ``"lodash"`` / ``"react"`` / ``"requests"`` to one shared
        # object. The chain head + tail are the most-repeated tokens
        # across a project; the interior elements are usually less
        # repetitive so we leave them as plain strings.
        import sys
        intern = sys.intern
        calls: list = []
        for c in self.calls:
            chain = list(c.chain)
            if chain:
                chain[0] = intern(chain[0])
                if len(chain) > 1:
                    chain[-1] = intern(chain[-1])
            entry: dict = {"line": c.line, "chain": chain}
            if c.caller is not None:
                entry["caller"] = intern(c.caller)
            if c.receiver_class is not None:
                entry["receiver_class"] = intern(c.receiver_class)
            parameter = _normalise_receiver_parameter(
                c.receiver_parameter, list(c.chain), c.receiver_class, c.caller, c.line)
            if c.receiver_unbound is not False or (c.receiver_parameter is not None and parameter is None):
                entry["receiver_unbound"] = True
            elif parameter is not None:
                entry["receiver_parameter"] = intern(parameter)
            if c.receiver_type is not None:
                entry["receiver_type"] = intern(c.receiver_type)
            # argument_identifiers omitted from serialised form when
            # empty — the vast majority of call sites have no
            # identifier args (constant args, no args, etc.) and
            # writing empty lists for all of them inflates inventory
            # JSON size meaningfully on large repos.
            if c.argument_identifiers:
                entry["argument_identifiers"] = [
                    intern(a) for a in c.argument_identifiers
                ]
            if self.symbol_schema:
                entry.update(start_byte=c.start_byte, end_byte=c.end_byte, scope_id=c.scope_id,
                             caller_definition_id=c.caller_definition_id,
                             lookup_complete=c.lookup_complete, absolute=c.absolute, lookup_mode=c.lookup_mode)
            if self.graph_quality_schema:
                entry.update(caller_status=c.caller_status, callee_status=c.callee_status,
                             caller_definition_id=c.caller_definition_id,
                             start_byte=c.start_byte, end_byte=c.end_byte)
            local_target = _normalise_go_local_function_target(c.go_local_function_target)
            if local_target is not None:
                entry["go_local_function_target"] = local_target
            calls.append(entry)

        # Intern import keys + values — the same dependency name
        # ("lodash") shows up as a value across thousands of files.
        out: dict = {
            "imports": {
                intern(k): intern(v)
                for k, v in self.imports.items()
            },
            "calls": calls,
            "indirection": sorted(self.indirection),
            "getattr_targets": sorted(self.getattr_targets),
            "classes": [
                {"name": k.name, "line": k.line,
                 "bases": list(k.bases),
                 "methods": [list(m) for m in k.methods],
                 "nested": bool(k.nested)}
                for k in self.classes
            ],
            "decorated_functions": [
                {"name": d.name, "line": d.line,
                 "decorators": [list(ch) for ch in d.decorators],
                 # ``decorator_args`` omitted when no decorator was a
                 # call — the majority (``@staticmethod``-style), and
                 # an all-None list carries no information.
                 **({"decorator_args": [
                     a.to_dict() if a is not None else None
                     for a in d.decorator_args
                 ]} if any(a is not None for a in d.decorator_args)
                    else {})}
                for d in self.decorated_functions
            ],
            "relative_imports": [list(ri) for ri in self.relative_imports],
        }
        if self.graph_quality_schema:
            out.update(graph_quality_schema=self.graph_quality_schema, definitions=self.definitions,
                       quality_losses=dict(self.quality_losses), parse_errors=self.parse_errors)
        if self.unresolved_call_schema:
            out.update(unresolved_call_schema=self.unresolved_call_schema,
                       unresolved_call_observations=[dict(call) for call in self.unresolved_call_observations],
                       unresolved_calls_omitted=self.unresolved_calls_omitted,
                       unresolved_parse_incomplete=self.unresolved_parse_incomplete,
                       unresolved_source_sha256=self.unresolved_source_sha256)
        if self.symbol_schema:
            out["parse_errors"] = self.parse_errors
            out.update(symbol_schema=self.symbol_schema, scopes=self.scopes,
                       definitions=self.definitions, lookup_complete=self.lookup_complete,
                       excluded_regions=self.excluded_regions)
        # Omit ``package_name`` when unset — Python / JS / TS files
        # all carry ``None`` here, which is the majority of any
        # mixed-language repo's files.
        if self.package_name is not None:
            out["package_name"] = self.package_name
        # The literal dynamic-dispatch facts are omitted when empty
        # (the common case for every file that doesn't use the
        # idiom) — same size rationale as ``argument_identifiers``.
        if self.function_aliases:
            aliases = _bounded_function_aliases(self.function_aliases)
            if aliases:
                out["function_aliases"] = aliases
        if self.dispatch_tables:
            out["dispatch_tables"] = {
                name: [list(ch) for ch in chains]
                for name, chains in self.dispatch_tables.items()
            }
        if self.subscript_calls:
            out["subscript_calls"] = [
                {"line": c.line, "chain": list(c.chain),
                 **({"caller": c.caller} if c.caller is not None else {})}
                for c in self.subscript_calls
            ]
        if self.getattr_calls:
            out["getattr_calls"] = [list(t) for t in self.getattr_calls]
        if self.constructed_objects:
            constructed: dict = {}
            for name, co in self.constructed_objects.items():
                co_entry: dict = {"chain": list(co.chain), "line": co.line}
                args = co.args.to_dict()
                # A zero-argument constructor's facts are all-empty —
                # omitting them round-trips to the default instance.
                if args != {"arg_count": 0}:
                    co_entry["args"] = args
                constructed[name] = co_entry
            out["constructed_objects"] = constructed
        if self.string_ref_calls:
            out["string_ref_calls"] = [
                {"line": c.line, "chain": list(c.chain),
                 **({"caller": c.caller} if c.caller is not None else {}),
                 "args": c.args.to_dict()}
                for c in self.string_ref_calls
            ]
        if self.unresolved_calls:
            out["unresolved_calls"] = [
                {"line": call.line, "caller": call.caller,
                 "caller_unknown": call.caller_unknown, "chain": list(call.chain),
                 "reasons": list(call.reasons)} for call in self.unresolved_calls
            ]
            out["unresolved_call_count"] = len(self.unresolved_calls)
            out["indirection"] = sorted(self.indirection | {INDIRECTION_UNRESOLVED_CALL})
        if self.parse_errors:
            out["parse_errors"] = True
        # Include layer: keys present exactly when extraction ran
        # (even if empty), so downstream can tell "no includes" from
        # "pre-edge-layer record" and backfill only the latter.
        if self.includes_extracted:
            out["includes"] = [e.to_dict() for e in self.includes]
            out["defines"] = [d.to_dict() for d in self.defines]
            if self.includes_truncated:
                out["includes_truncated"] = True
            if self.direct_access_guard is not None:
                out["direct_access_guard"] = dict(self.direct_access_guard)
            if self.parse_errors:
                out["parse_errors"] = True
            if self.boundaries:
                out["boundaries"] = [dict(b) for b in self.boundaries]
        if (self.unresolved_parse_incomplete
                or not _function_alias_payload_is_valid(self.function_aliases)):
            out["unresolved_parse_incomplete"] = True
            out["indirection"] = sorted(set(out["indirection"]) | {INDIRECTION_INCOMPLETE_PARSE})
        private_methods = _normalise_python_private_methods(self.python_private_methods)
        if private_methods is not None:
            out["python_private_methods"] = private_methods
        definitions = _normalise_python_definitions(self.python_definitions)
        if definitions is not None:
            out["python_definitions"] = definitions
        channel = {}
        if self.scoped_import_calls:
            channel["scoped_import_calls"] = self.scoped_import_calls
        if self.scoped_import_receipt is not None:
            channel["scoped_import_receipt"] = self.scoped_import_receipt
        if self.scoped_import_loss is not False:
            channel["scoped_import_loss"] = self.scoped_import_loss
        if channel:
            channel.setdefault("scoped_import_calls", self.scoped_import_calls)
            scoped, receipt, loss = _normalise_scoped_import_channel(channel)
            loss |= not _scoped_import_rows_match(scoped, calls)
            out["scoped_import_calls"] = scoped
            if receipt is not None:
                out["scoped_import_receipt"] = receipt
            if loss:
                out["scoped_import_loss"] = True
        private_methods = _normalise_python_private_methods(self.python_private_methods)
        if private_methods is not None:
            out["python_private_methods"] = private_methods
        definitions = _normalise_python_definitions(self.python_definitions)
        if definitions is not None:
            out["python_definitions"] = definitions
        if (self.unresolved_parse_incomplete
                or not _function_alias_payload_is_valid(self.function_aliases)):
            out["unresolved_parse_incomplete"] = True
            out["indirection"] = sorted(set(out["indirection"]) | {INDIRECTION_INCOMPLETE_PARSE})
        return out

    @classmethod
    def from_dict(cls, d: dict) -> FileCallGraph:
        rel = d.get("relative_imports") or []
        alias_payload = d.get("function_aliases", {})
        alias_loss = not _function_alias_payload_is_valid(alias_payload)
        scoped, receipt, loss = _normalise_scoped_import_channel(d)
        loss = loss or not _scoped_import_rows_match(scoped, d.get("calls"))
        return cls(
            python_definitions=_normalise_python_definitions(d.get("python_definitions")),
            python_private_methods=_normalise_python_private_methods(d.get("python_private_methods")),
            scoped_import_calls=scoped,
            scoped_import_loss=loss,
            scoped_import_receipt=receipt,
            imports=dict(d.get("imports") or {}),
            calls=[
                CallSite(
                    line=int(c.get("line") or 0),
                    chain=list(c.get("chain") or []),
                    caller=c.get("caller"),
                    receiver_class=c.get("receiver_class"),
                    receiver_unbound=(c.get("receiver_unbound", False) is not False
                        or ("receiver_parameter" in c and _normalise_receiver_parameter(
                            c.get("receiver_parameter"), c.get("chain"),
                            c.get("receiver_class"), c.get("caller"), c.get("line")) is None)),
                    receiver_parameter=_normalise_receiver_parameter(
                        c.get("receiver_parameter"), c.get("chain"),
                        c.get("receiver_class"), c.get("caller"), c.get("line")),
                    # Older inventories pre-date argument_identifiers;
                    # `or []` defaults to empty for backwards compat.
                    argument_identifiers=list(
                        c.get("argument_identifiers") or []
                    ),
                    receiver_type=c.get("receiver_type"),
                    go_local_function_target=_normalise_go_local_function_target(c.get("go_local_function_target")),
                    start_byte=c.get("start_byte"), end_byte=c.get("end_byte"), scope_id=c.get("scope_id"),
                    caller_definition_id=c.get("caller_definition_id"),
                    lookup_complete=c.get("lookup_complete") is True,
                    absolute=c.get("absolute") is True, lookup_mode=c.get("lookup_mode") or "unknown",
                    caller_status=c.get("caller_status") or "legacy",
                    callee_status=c.get("callee_status") or "known",
                )
                for c in (d.get("calls") or [])
            ],
            unresolved_calls=[UnresolvedCallSite(
                line=int(c.get("line") or 0), caller=c.get("caller"),
                caller_unknown=bool(c.get("caller_unknown", True)),
                chain=list(c.get("chain") or []), reasons=list(c.get("reasons") or []),
            ) for c in (d.get("unresolved_calls") or [])],
            indirection=set(d.get("indirection") or []) | (
                {INDIRECTION_UNRESOLVED_CALL} if d.get("unresolved_calls") else set()) | (
                {INDIRECTION_INCOMPLETE_PARSE} if alias_loss else set()),
            getattr_targets=set(d.get("getattr_targets") or []),
            classes=[
                ClassDef(
                    name=str(k.get("name", "")),
                    line=int(k.get("line") or 0),
                    bases=list(k.get("bases") or []),
                    methods=[
                        (str(m[0]), int(m[1] or 0))
                        for m in (k.get("methods") or [])
                        if isinstance(m, (list, tuple)) and len(m) >= 2
                    ],
                    nested=bool(k.get("nested", False)),
                )
                for k in (d.get("classes") or [])
            ],
            decorated_functions=[
                _decorated_function_from_dict(df)
                for df in (d.get("decorated_functions") or [])
            ],
            package_name=d.get("package_name"),
            graph_quality_schema=int(d.get("graph_quality_schema") or 0),
            quality_losses=dict(d.get("quality_losses") or {}),
            unresolved_call_schema=int(d.get("unresolved_call_schema") or 0),
            unresolved_call_observations=[dict(call) for call in (d.get("unresolved_call_observations") or []) if isinstance(call, dict)],
            unresolved_calls_omitted=max(0, int(d.get("unresolved_calls_omitted") or 0)),
            unresolved_parse_incomplete=(d.get("unresolved_parse_incomplete") is True or alias_loss),
            unresolved_source_sha256=d.get("unresolved_source_sha256") or "",
            excluded_regions=list(d.get("excluded_regions") or []),
            symbol_schema=int(d.get("symbol_schema") or 0),
            scopes=list(d.get("scopes") or []),
            definitions=list(d.get("definitions") or []),
            lookup_complete=d.get("lookup_complete") is True,
            relative_imports=[
                (int(r[0] or 0), str(r[1] or ""), str(r[2] or ""),
                 r[3] if len(r) > 3 else None)
                for r in rel if isinstance(r, (list, tuple)) and len(r) >= 3
            ],
            # Inventories written before these facts existed simply
            # lack the keys — default to empty (consumers degrade to
            # the file-scoped indirection flags, exactly the pre-fact
            # behaviour).
            function_aliases=_bounded_function_aliases(alias_payload),
            dispatch_tables={
                str(name): [
                    [str(p) for p in ch]
                    for ch in chains if isinstance(ch, (list, tuple))
                ]
                for name, chains in (d.get("dispatch_tables") or {}).items()
                if isinstance(chains, (list, tuple))
            },
            subscript_calls=[
                CallSite(
                    line=int(c.get("line") or 0),
                    chain=list(c.get("chain") or []),
                    caller=c.get("caller"),
                )
                for c in (d.get("subscript_calls") or [])
                if isinstance(c, dict)
            ],
            getattr_calls=[
                (int(t[0] or 0),
                 str(t[1]) if t[1] is not None else None,
                 str(t[2]) if t[2] is not None else None)
                for t in (d.get("getattr_calls") or [])
                if isinstance(t, (list, tuple)) and len(t) >= 3
            ],
            constructed_objects={
                str(name): ConstructedObject(
                    chain=[str(p) for p in (co.get("chain") or [])],
                    line=int(co.get("line") or 0),
                    args=_argument_facts_from(co.get("args")),
                )
                for name, co in (d.get("constructed_objects") or {}).items()
                if isinstance(co, dict)
            },
            string_ref_calls=[
                StringRefCall(
                    line=int(c.get("line") or 0),
                    chain=list(c.get("chain") or []),
                    caller=c.get("caller"),
                    args=_argument_facts_from(c.get("args")),
                )
                for c in (d.get("string_ref_calls") or [])
                if isinstance(c, dict)
            ],
            includes=[
                IncludeEdge.from_dict(e)
                for e in (d.get("includes") or [])
                if isinstance(e, dict)
            ],
            defines=[
                IncludeDefine.from_dict(x)
                for x in (d.get("defines") or [])
                if isinstance(x, dict)
            ],
            includes_extracted="includes" in d,
            includes_truncated=bool(d.get("includes_truncated", False)),
            direct_access_guard=(
                dict(d["direct_access_guard"])
                if isinstance(d.get("direct_access_guard"), dict) else None
            ),
            parse_errors=bool(d.get("parse_errors", False)),
            boundaries=[
                dict(b) for b in (d.get("boundaries") or [])
                if isinstance(b, dict)
            ],
        )




def _function_alias_payload_is_valid(value: Any) -> bool:
    """Admit an optional candidate map as a whole, never a hidden prefix."""
    from core.inventory.python_function_aliases import (
        FUNCTION_ALIAS_CAP, FUNCTION_ALIAS_NAME_CAP, FUNCTION_ALIAS_TARGET_CAP,
    )

    return (isinstance(value, dict) and len(value) <= FUNCTION_ALIAS_CAP
            and all(isinstance(name, str) and isinstance(target, str)
                    and len(name) <= FUNCTION_ALIAS_NAME_CAP and len(target) <= FUNCTION_ALIAS_TARGET_CAP
                    and name.isidentifier() and 1 <= len(target.split(".")) <= 2
                    and all(part.isidentifier() and len(part) <= FUNCTION_ALIAS_NAME_CAP
                            for part in target.split("."))
                    for name, target in value.items()))


def _bounded_function_aliases(value: Any) -> dict[str, str]:
    """Bound the optional candidate map in both serialization directions."""
    return dict(value) if _function_alias_payload_is_valid(value) else {}


def _record_unresolved_call(graph: FileCallGraph, node: Any, caller: str | None,
                            reason: str, *, offsets: list[int] | None = None) -> None:
    """Retain a discarded invocation; names are never guessed or evaluated."""
    graph.indirection.add(INDIRECTION_UNRESOLVED_CALL)
    if len(graph.unresolved_call_observations) >= _UNRESOLVED_CALL_CAP:
        graph.unresolved_calls_omitted += 1
        return
    if isinstance(node, ast.AST):
        line = getattr(node, "lineno", 0)
        end_line = getattr(node, "end_lineno", line)
        column = getattr(node, "col_offset", 0)
        end_column = getattr(node, "end_col_offset", column)
        start = offsets[line - 1] + column if offsets and line else None
        end = offsets[end_line - 1] + end_column if offsets and end_line else None
    else:
        line, column = node.start_point[0] + 1, node.start_point[1]
        start, end = node.start_byte, node.end_byte
    graph.unresolved_call_observations.append({"start_byte": start, "end_byte": end,
        "line": line, "column": column, "caller": caller, "reason": reason})


def _stamp_call_extraction(graph: FileCallGraph, content: str, tree: Any = None,
                           *, python_parsed: bool = False) -> FileCallGraph:
    """Version the captured static view, retaining unsupported-source loss."""
    raw = content.encode("utf-8", errors="replace")
    graph.unresolved_call_schema = 2
    graph.unresolved_source_sha256 = hashlib.sha256(raw).hexdigest()
    if not python_parsed:
        root = tree.root_node if tree is not None else None
        matching = (root is not None and root.start_byte == 0
                    and root.end_byte == len(raw) and root.text == raw)
        graph.unresolved_parse_incomplete = not matching or root is None or bool(root.has_error)
        if graph.unresolved_parse_incomplete:
            graph.indirection.add(INDIRECTION_INCOMPLETE_PARSE)
        if not matching:
            # Foreign-node offsets cannot be attributed to this source capture.
            graph.unresolved_call_observations.clear()
    return graph


def _attach_symbol_scopes(graph: FileCallGraph, content: str, language: str, tree: Any) -> FileCallGraph:
    """Bind graph facts to parser-owned lexical regions, without target execution."""
    from core.inventory.symbols import analyse_symbols

    symbols = analyse_symbols(content, language, tree)
    graph.parse_errors = bool(tree.root_node.has_error)
    graph.symbol_schema = 2
    graph.excluded_regions = symbols.get("excluded_regions", [])
    graph.scopes = symbols["scopes"]
    graph.definitions = symbols["definitions"]
    graph.lookup_complete = symbols.get("lookup_complete") is True and not graph.indirection
    regions = {(r["start_byte"], r["end_byte"]): r for r in symbols.get("call_regions", [])}
    for call in graph.calls:
        region = regions.get((call.start_byte, call.end_byte))
        if region is not None:
            call.scope_id = region["scope_id"]
            call.caller_definition_id = region.get("caller_definition_id")
            call.lookup_complete = region.get("lookup_complete") is True
            call.absolute = region.get("absolute") is True
            call.lookup_mode = region.get("lookup_mode") or "unknown"
    represented = {(call.start_byte, call.end_byte) for call in graph.calls}
    missing = [region for start, region in regions.items() if start not in represented]
    if missing:
        graph.lookup_complete = False
        graph.excluded_regions.extend({"start_byte": r["start_byte"], "end_byte": r["end_byte"],
                                       "reason": "unrepresented_call"} for r in missing)
    return graph


def _argument_facts_from(raw: object) -> CallArgumentFacts:
    """Argument facts from a serialised value of unknown shape —
    non-dicts degrade to the empty default."""
    if isinstance(raw, dict):
        return CallArgumentFacts.from_dict(raw)
    return CallArgumentFacts()


def _decorated_function_from_dict(df: dict) -> DecoratedFunction:
    """Rebuild one decorated-function record, index-aligning
    ``decorator_args`` with the kept ``decorators`` (a malformed
    chain entry drops BOTH its chain and its args so the alignment
    contract survives hand-corrupted artifacts). Inventories written
    before ``decorator_args`` existed default every entry to None."""
    raw_chains = df.get("decorators") or []
    raw_args = df.get("decorator_args")
    if not isinstance(raw_args, list) or len(raw_args) != len(raw_chains):
        raw_args = [None] * len(raw_chains)
    chains: list[list[str]] = []
    args: list[CallArgumentFacts | None] = []
    for ch, a in zip(raw_chains, raw_args):
        if not isinstance(ch, (list, tuple)):
            continue
        chains.append(list(ch))
        args.append(CallArgumentFacts.from_dict(a)
                    if isinstance(a, dict) else None)
    return DecoratedFunction(
        name=str(df.get("name", "")),
        line=int(df.get("line") or 0),
        decorators=chains,
        decorator_args=args,
    )


def _drive_visit(visitor, root) -> None:
    """Explicit-stack driver for the generator-based tree-sitter walkers.

    Each walker implements ``_visit(node)`` as a GENERATOR that yields
    the child nodes to descend into (where the old recursive code
    called ``self.walk(child)``). Pre-visit work runs before the
    yields; post-visit work (scope pops in ``finally`` blocks) runs
    when the generator resumes after its last yield — i.e. after the
    subtree is fully processed — which reproduces recursive execution
    order exactly while keeping all state on the heap. Real ASTs
    (openssl's ssl/s3_lib.c parses >1000 levels deep) blew Python's
    recursion limit in the old form and got whole files silently
    dropped from the inventory.
    """
    stack = [visitor._visit(root)]
    try:
        while stack:
            try:
                child = next(stack[-1])
            except StopIteration:
                stack.pop()
            else:
                stack.append(visitor._visit(child))
    finally:
        # On exception, close inner-first so generator ``finally``
        # blocks run in the same order recursive unwinding would.
        while stack:
            stack.pop().close()


def extract_call_graph_python(content: str) -> FileCallGraph:
    """Walk a Python source string and return its
    :class:`FileCallGraph`.

    Returns a graph with no resolved calls and an incomplete-parse
    uncertainty flag on syntax errors. A malformed file must neither
    crash inventory construction nor establish absence. The resolver treats "no data" as "no
    evidence". Parse failure carries uncertainty: an unavailable graph
    cannot demonstrate that the source does not call a target.
    """
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(content)
    except SyntaxError as e:
        logger.debug("call_graph: skip unparseable file (%s)", e)
        return _stamp_call_extraction(FileCallGraph(), content)

    walker = _PythonCallGraph(content)
    walker.visit(tree)
    walker.graph.python_definitions = _python_definition_facts(tree, content, walker.graph.calls)
    walker.graph.python_private_methods = _python_private_method_facts(tree, content)
    return _stamp_call_extraction(walker.graph, content, python_parsed=True)


def _stable_annotated_dispatch_tables(tree: ast.AST) -> set[str]:
    """Bounded admission for additional typed-table heuristic observations.

    A table with visible rebinding, shadowing, mutation or escape is not a
    syntactically closed literal table. Refusing this optimization retains opaque subscript
    markers; even admitted tables remain heuristic dynamic edges.
    """
    nodes: list[ast.AST] = []
    parents: dict[int, ast.AST | None] = {}
    candidates: dict[str, list[ast.AnnAssign]] = {}
    stack: list[tuple[ast.AST, ast.AST | None, bool]] = [(tree, None, False)]
    while stack:
        node, parent, nested = stack.pop()
        if len(nodes) >= 65_536:
            return set()
        nodes.append(node)
        parents[id(node)] = parent
        if (not nested and isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name) and isinstance(node.value, ast.Dict)):
            candidates.setdefault(node.target.id, []).append(node)
        nested = nested or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda))
        stack.extend((child, node, nested) for child in ast.iter_child_nodes(node))
    eligible = {name for name, assignments in candidates.items() if len(assignments) == 1}
    if not eligible:
        return set()
    refused: set[str] = set()
    for node in nodes:
        if isinstance(node, ast.Name) and node.id in eligible:
            parent = parents[id(node)]
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                if parent is not candidates[node.id][0] or parent.target is not node:
                    refused.add(node.id)
            else:
                grandparent = parents.get(id(parent))
                if not (isinstance(parent, ast.Subscript) and parent.value is node
                        and isinstance(grandparent, ast.Call) and grandparent.func is parent):
                    refused.add(node.id)
        name = getattr(node, "name", None)
        if isinstance(name, str) and name in eligible:
            refused.add(name)
        if isinstance(node, ast.arg) and node.arg in eligible:
            refused.add(node.arg)
        if isinstance(node, ast.alias):
            refused.add(node.asname or node.name.split(".")[0])
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            refused.update(node.names)
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id in ("exec", "eval", "globals", "locals", "vars", "setattr", "delattr")):
            return set()
    return eligible - refused


def _normalise_python_private_methods(value):
    """Optional source-bound private identifier aliases, never display metadata."""
    if not isinstance(value, list) or not 1 <= len(value) <= 256:
        return None
    copied = []
    aliases = set()
    for row in value:
        if not isinstance(row, dict) or set(row) != {
                "class", "class_line", "raw", "name", "line", "end"}:
            return None
        cls, raw, name = row["class"], row["raw"], row["name"]
        if (any(type(part) is not str or not 0 < len(part) <= 256
                or not part.isascii() or not part.isidentifier()
                for part in (cls, raw, name))
                or not cls.lstrip("_") or not raw.startswith("__")
                or raw.endswith("__") or name != "_" + cls.lstrip("_") + raw
                or any(type(row[key]) is not int for key in ("class_line", "line", "end"))
                or not 0 < row["class_line"] < row["line"] <= row["end"] < 2 ** 31
                or (cls, name) in aliases):
            return None
        aliases.add((cls, name))
        copied.append(dict(row))
    return copied


def _python_private_method_facts(tree, content):
    # This is declaration identity only: no constructor/MRO/instance inference.
    if len(content) > 65536:
        return None
    namespace = {"exec", "eval", "globals", "locals", "vars", "getattr", "setattr",
                 "delattr", "hasattr", "__getattribute__", "__getattr__", "attrgetter",
                 "methodcaller", "f_globals", "f_locals", "__globals__", "__dict__"}
    pending = [tree]
    seen = 0
    while pending:
        node = pending.pop()
        seen += 1
        if seen > 8192:
            return None
        if ((isinstance(node, ast.Name) and node.id in namespace | {"__builtins__", "__import__"})
                or (isinstance(node, ast.Attribute) and node.attr in namespace)
                or isinstance(node, (ast.Global, ast.Nonlocal, ast.NamedExpr))
                or (isinstance(node, (ast.Attribute, ast.Subscript))
                    and isinstance(node.ctx, (ast.Store, ast.Del)))
                or (isinstance(node, ast.Import)
                    and any(alias.name == "builtins" for alias in node.names))
                or (isinstance(node, ast.ImportFrom)
                    and (node.module == "builtins" or any(alias.name == "*" or alias.name in namespace
                                                        for alias in node.names)))):
            return None
        pending.extend(ast.iter_child_nodes(node))
    names = set()
    owners = []
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            bindings = [node.name]
            if isinstance(node, ast.ClassDef):
                owners.append(node)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            bindings = [alias.asname or (alias.name.split(".")[0]
                        if isinstance(node, ast.Import) else alias.name) for alias in node.names]
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and type(node.value.value) is str:
            continue
        else:
            return None
        for name in bindings:
            if name in names:
                return None
            names.add(name)
    rows = []
    lines = content.splitlines()
    for owner in owners:
        if (not owner.name.isascii() or not owner.name.lstrip("_") or len(owner.name) > 128
                or owner.bases or owner.keywords or owner.decorator_list
                or getattr(owner, "type_params", ())):
            continue
        header = lines[owner.lineno - 1].lstrip()
        if not header.startswith("class ") or header[6:].split(":", 1)[0].strip() != owner.name:
            continue
        candidates = []
        effective = set()
        valid = True
        for method in owner.body:
            if isinstance(method, ast.Pass) or (isinstance(method, ast.Expr)
                    and isinstance(method.value, ast.Constant) and type(method.value.value) is str):
                continue
            if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                valid = False
                break
            if method.decorator_list or not method.name.isascii() or len(method.name) > 128:
                valid = False
                break
            text = lines[method.lineno - 1].lstrip()
            prefix = "async def " if isinstance(method, ast.AsyncFunctionDef) else "def "
            raw = text[len(prefix):].split("(", 1)[0].strip() if text.startswith(prefix) else ""
            if raw != method.name:
                valid = False
                break
            private = raw.startswith("__") and not raw.endswith("__")
            name = "_" + owner.name.lstrip("_") + raw if private else raw
            if name in effective:
                valid = False
                break
            effective.add(name)
            if private:
                candidates.append({"class": owner.name, "class_line": owner.lineno,
                                   "raw": raw, "name": name, "line": method.lineno,
                                   "end": method.end_lineno})
        if valid:
            if len(rows) + len(candidates) > 256:
                return None
            rows.extend(candidates)
    return _normalise_python_private_methods(rows)


def _normalise_python_definitions(value):
    """Optional complete, bounded module-function identity observations.

    Invalid/legacy channels gain no authority; display names stay inventory-owned.
    """
    if not isinstance(value, list) or not 1 <= len(value) <= 256:
        return None
    out = []
    names = set()
    call_count = 0
    for row in value:
        if not isinstance(row, dict) or set(row) != {"raw", "name", "line", "end", "calls"}:
            return None
        raw, name = row["raw"], row["name"]
        if (type(raw) is not str or type(name) is not str
                or not 0 < len(raw) <= 128 or not raw.isidentifier()
                or unicodedata.normalize("NFKC", raw) != name
                or not name.isidentifier() or name in names
                or type(row["line"]) is not int or type(row["end"]) is not int
                or not 0 < row["line"] <= row["end"] < 2 ** 31):
            return None
        calls = row["calls"]
        if not isinstance(calls, list):
            return None
        copied_calls = []
        for site in calls:
            call_count += 1
            if (call_count > 4096 or not isinstance(site, dict)
                    or set(site) != {"line", "chain"}
                    or type(site["line"]) is not int
                    or not row["line"] <= site["line"] <= row["end"]
                    or not isinstance(site["chain"], list)
                    or not 1 <= len(site["chain"]) <= 8
                    or any(type(part) is not str or not 0 < len(part) <= 128
                           or not part.isidentifier() for part in site["chain"])):
                return None
            copied_calls.append({"line": site["line"], "chain": list(site["chain"])})
        names.add(name)
        out.append({**row, "calls": copied_calls})
    return out


def _python_definition_facts(tree, content, calls):
    # Deliberately closed module: direct undecorated free functions/imports only.
    # No class/nested/conditional definition or module-side rebinding proof is inferred.
    if len(content) > 65536:
        return None
    pending = [tree]
    count = 0
    namespace_ops = {"exec", "eval", "globals", "locals", "vars"}
    reflection_ops = {"getattr", "setattr", "delattr", "hasattr", "__getattribute__",
                      "__getattr__", "attrgetter", "methodcaller"}
    namespace_attributes = namespace_ops | reflection_ops | {"f_globals", "f_locals", "__globals__", "__dict__"}
    while pending:
        node = pending.pop()
        count += 1
        if count > 8192:
            return None
        # Explicit namespace-operation exposure invalidates the closed source
        # proof even when referenced as a value or through an import alias.
        if ((isinstance(node, ast.Name)
             and node.id in namespace_ops | reflection_ops | {"__builtins__", "__import__"})
                or (isinstance(node, ast.Attribute) and node.attr in namespace_attributes)
                or (isinstance(node, ast.Import)
                    and any(alias.name == "builtins" for alias in node.names))
                or (isinstance(node, ast.ImportFrom)
                    and (node.module == "builtins"
                         or any(alias.name in reflection_ops for alias in node.names)))):
            return None
        pending.extend(ast.iter_child_nodes(node))
    rows = []
    imports = set()
    lines = content.splitlines()
    functions = []
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if alias.name == "*":
                    return None
                name = alias.asname or (alias.name.split(".")[0]
                                        if isinstance(node, ast.Import) else alias.name)
                if name in imports:
                    return None
                imports.add(name)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args
            if (node.decorator_list or node.returns is not None
                    or getattr(node, "type_params", ()) or args.defaults
                    or any(default is not None for default in args.kw_defaults)
                    or any(arg.annotation is not None for arg in (
                        *args.posonlyargs, *args.args, *args.kwonlyargs,
                        *((args.vararg,) if args.vararg else ()),
                        *((args.kwarg,) if args.kwarg else ())))
                    or len(functions) >= 256):
                return None
            functions.append(node)
        elif not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
                  and type(node.value.value) is str):
            return None
    names = {node.name for node in functions}
    if len(names) != len(functions) or names & imports:
        return None
    for node in functions:
        # Header spelling, not AST-normalized display; reject multiline/name uncertainty.
        header = lines[node.lineno - 1].lstrip()
        prefix = "async def " if isinstance(node, ast.AsyncFunctionDef) else "def "
        if not header.startswith(prefix):
            return None
        raw = header[len(prefix):].split("(", 1)[0].strip()
        # Refuse local bindings/captures of any module callable/import; no flow binder.
        frame = _python_import_frame(node, 0)
        if frame["opaque"] or frame["bound"] & (names | imports):
            return None
        for child in ast.walk(node):
            if child is not node and isinstance(child, (
                    ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda,
                    ast.Global, ast.Nonlocal, ast.NamedExpr, ast.AnnAssign, ast.TypeAlias, ast.GeneratorExp,
                    ast.ListComp, ast.SetComp, ast.DictComp)):
                return None
        rows.append({"raw": raw, "name": node.name,
                     "line": node.lineno, "end": node.end_lineno,
                     "calls": [{"line": site.line, "chain": list(site.chain)}
                               for site in calls if site.caller == node.name
                               and node.lineno <= site.line <= node.end_lineno]})
    return _normalise_python_definitions(rows)


_PYTHON_BUILTIN_NAMES = frozenset(dir(builtins))
_PYTHON_HARD_KEYWORDS = frozenset({
    "False", "None", "True", "and", "as", "assert", "async", "await", "break",
    "class", "continue", "def", "del", "elif", "else", "except", "finally",
    "for", "from", "global", "if", "import", "in", "is", "lambda", "nonlocal",
    "not", "or", "pass", "raise", "return", "try", "while", "with", "yield",
})


def _normalise_receiver_parameter(value, chain, receiver_class, caller, line):
    """Strict bounded optional parameter evidence; never coerce a token."""
    if value is None:
        return None
    def token(item, limit=512):
        return (type(item) is str and 0 < len(item) <= limit
                and item.isidentifier() and item not in _PYTHON_HARD_KEYWORDS)
    if (not token(value) or value in ("self", "cls")
            or not isinstance(chain, list) or len(chain) != 2
            or not token(chain[0]) or not token(chain[1], 4096)
            or value != chain[0] or not token(receiver_class) or not token(caller)
            or type(line) is not int or not 0 < line < 2 ** 31):
        return None
    return value


_SCOPED_IMPORT_CALL_CAP = 2000


def _normalise_scoped_import_calls(value: Any, version: int = 1) -> tuple[list[dict], bool]:
    """Keep bounded optional import facts; loss never restores legacy identity."""
    if (version not in (1, 2) or not isinstance(value, list)
            or len(value) > _SCOPED_IMPORT_CALL_CAP):
        return [], True
    out = []
    loss = False
    for site in value:
        if not isinstance(site, dict):
            loss = True
            continue
        line, caller = site.get("line"), site.get("caller")
        index = site.get("call_index")
        chain, target = site.get("chain"), site.get("import_target")
        if (type(index) is not int or not 0 <= index < 2 ** 31
                or type(line) is not int or line < 1
                or not isinstance(chain, list) or not 1 <= len(chain) <= 64
                or not all(isinstance(part, str) and len(part) <= 4096
                           and part.isidentifier() for part in chain)
                or (caller is not None and (not isinstance(caller, str)
                                            or len(caller) > 4096))):
            loss = True
            continue
        if (not isinstance(target, str) or len(target) > 4096
                or (target and (len(target) - len(target.lstrip(".")) > 64
                    or not target.lstrip(".")
                    or not all(part.isidentifier() for part in target.lstrip(".").split("."))))):
            target = ""
            loss = True
        row = {"call_index": index, "line": line, "caller": caller, "chain": list(chain),
               "import_target": target}
        if version == 2:
            kind = site.get("binding_kind")
            if (set(site) != set(row) | {"binding_kind"}
                    or type(kind) is not str or kind not in ("import", "function_copy")
                    or (kind == "function_copy" and
                        (not target or target.startswith(".") or len(chain) != 1 or not caller
                         or not caller.isidentifier()))):
                loss = True
            else:
                row["binding_kind"] = kind
        elif "binding_kind" in site:
            loss = True
        out.append(row)
    return out, loss


def _python_eager_class_namespace_writes(node: ast.ClassDef) -> tuple[set[str], set[str], bool]:
    """Potential namespace writes during class creation, not class name binds.

    Class-local aliases/shadows and implicit scopes cannot prove an outer
    object identity here. They refuse ownership rather than guessing it.
    Nested callable bodies and generator bodies remain deferred.
    """
    mutators = {"update", "setdefault", "pop", "popitem", "clear",
                "__setitem__", "__delitem__", "__ior__"}

    def headers(child):
        if isinstance(child, ast.ClassDef):
            result = [*child.decorator_list, *child.bases,
                      *(item.value for item in child.keywords)]
        else:
            args = child.args
            result = [*getattr(child, "decorator_list", ()), *args.defaults,
                      *(value for value in args.kw_defaults if value is not None),
                      *(arg.annotation for arg in (
                          *args.posonlyargs, *args.args, *args.kwonlyargs,
                          *(arg for arg in (args.vararg, args.kwarg) if arg is not None))
                        if arg.annotation is not None)]
            returned = getattr(child, "returns", None)
            if returned is not None:
                result.append(returned)
        result.extend(getattr(child, "type_params", ()))
        return result

    def class_bindings(owner):
        names = set()
        stack = list(owner.body)
        while stack:
            child = stack.pop()
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                if not isinstance(child, ast.Lambda):
                    names.add(child.name)
                stack.extend(headers(child))
                continue
            if isinstance(child, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                if child.generators:
                    stack.append(child.generators[0].iter)
                continue  # iteration targets are not class-local bindings
            if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
                names.add(child.id)
            if isinstance(child, (ast.Import, ast.ImportFrom)):
                names.update(alias.asname or (alias.name.split(".")[0]
                             if isinstance(child, ast.Import) else alias.name)
                             for alias in child.names)
            if isinstance(child, (ast.Global, ast.Nonlocal)):
                names.update(child.names)
            if isinstance(child, ast.ExceptHandler) and child.name:
                names.add(child.name)
            if isinstance(child, (ast.MatchAs, ast.MatchStar)) and child.name:
                names.add(child.name)
            if isinstance(child, ast.MatchMapping) and child.rest:
                names.add(child.rest)
            stack.extend(ast.iter_child_nodes(child))
        return names

    roots, direct_roots = set(), set()
    ambiguous = False
    pending = [(node, set())]
    while pending:
        owner, inherited_shadows = pending.pop()
        shadows = inherited_shadows | class_bindings(owner)
        stack = [(child, False) for child in owner.body]
        while stack:
            child, implicit = stack.pop()
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Lambda):
                stack.extend((item, implicit) for item in headers(child.func))
                stack.append((child.func.body, True))  # invoked, but lambda bindings are unproved
                stack.extend((item, implicit) for item in child.args)
                stack.extend((item.value, implicit) for item in child.keywords)
                continue
            if isinstance(child, ast.ClassDef):
                pending.append((child, shadows))
                stack.extend((item, implicit) for item in headers(child))
                continue
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                stack.extend((item, implicit) for item in headers(child))
                continue
            if isinstance(child, ast.GeneratorExp):
                if child.generators:
                    stack.append((child.generators[0].iter, implicit))
                continue
            if isinstance(child, (ast.ListComp, ast.SetComp, ast.DictComp)):
                stack.extend((item, True) for item in ast.iter_child_nodes(child))
                continue
            namespace = None
            if (isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute)
                    and child.func.attr in mutators):
                namespace = child.func.value
            elif (isinstance(child, (ast.Attribute, ast.Subscript))
                  and isinstance(child.ctx, (ast.Store, ast.Del))):
                namespace = child.value if isinstance(child, ast.Subscript) else child
            if isinstance(namespace, ast.Attribute) and namespace.attr == "__dict__":
                target = namespace.value
                direct = isinstance(target, ast.Name)
                while isinstance(target, (ast.Attribute, ast.Subscript)):
                    target = target.value
                if not isinstance(target, ast.Name) or implicit or target.id in shadows:
                    ambiguous = True
                else:
                    roots.add(target.id)
                    if direct:
                        direct_roots.add(target.id)
            stack.extend((item, implicit) for item in ast.iter_child_nodes(child))
    return roots, direct_roots, ambiguous


def _python_receiver_frame(node, depth: int, method: bool, named_method: bool = False,
                           method_context: bool = False) -> dict:
    """Visible writes can disprove a conventional self/cls receiver."""
    args = [*node.args.posonlyargs, *node.args.args]
    parameters = {arg.arg for arg in (*args, *node.args.kwonlyargs)}
    parameters.update(arg.arg for arg in (node.args.vararg, node.args.kwarg) if arg)
    receiver = args[0].arg if args else None
    receiver_names = {"self", "cls"}
    if named_method and receiver is not None:
        receiver_names.add(receiver)
    writes: set[str] = set()
    slots: set[tuple[str, str]] = set()

    def slot(target):
        namespace = target.value if isinstance(target, ast.Subscript) else target
        if (isinstance(namespace, ast.Attribute) and namespace.attr == "__dict__"
                and isinstance(namespace.value, ast.Name)
                and namespace.value.id in receiver_names):
            slots.add((namespace.value.id, "*"))
            return
        parts = []
        while isinstance(target, (ast.Attribute, ast.Subscript)):
            parts.append(target.attr if isinstance(target, ast.Attribute) else "*")
            target = target.value
        if isinstance(target, ast.Name) and target.id in receiver_names:
            member = parts[-1] if parts else "*"
            if named_method and target.id == receiver and member == "__class__":
                member = "*"
            slots.add((target.id, member))

    stack = list(node.body)
    while stack:
        child = stack.pop()
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            if not isinstance(child, ast.Lambda):
                writes.add(child.name)
            if isinstance(child, ast.ClassDef):
                _, receiver_roots, uncertain = _python_eager_class_namespace_writes(child)
                slots.update((root, "*") for root in receiver_roots if root in receiver_names)
                if uncertain:
                    writes.update(receiver_names)
                stack.extend([*child.decorator_list, *child.bases,
                              *(item.value for item in child.keywords)])
            else:
                arguments = child.args
                annotations = [argument.annotation for argument in (
                    *arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs,
                    *(argument for argument in (arguments.vararg, arguments.kwarg)
                      if argument is not None)) if argument.annotation is not None]
                stack.extend([*getattr(child, "decorator_list", []), *arguments.defaults,
                              *(value for value in arguments.kw_defaults if value is not None),
                              *annotations])
                result = getattr(child, "returns", None)
                if result is not None:
                    stack.append(result)
            # Header evaluation may be eager, lazy, or explicitly requested
            # under the target's annotation model. Potential writes refuse;
            # string annotation contents are never evaluated or guessed.
            stack.extend(getattr(child, "type_params", ()))
            if not isinstance(child, (ast.ClassDef, ast.Lambda)):
                for nested in ast.walk(child):
                    if isinstance(nested, ast.Nonlocal):
                        writes.update(nested.names)
            continue
        if isinstance(child, ast.comprehension):
            stack.extend([child.iter, *child.ifs])
            for target in ast.walk(child.target):
                if isinstance(target, (ast.Attribute, ast.Subscript)):
                    slot(target)
            continue
        if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
            writes.add(child.id)
        if isinstance(child, (ast.Attribute, ast.Subscript)) and isinstance(child.ctx, (ast.Store, ast.Del)):
            slot(child)
        if isinstance(child, (ast.Global, ast.Nonlocal)):
            writes.update(child.names)
        if isinstance(child, ast.ExceptHandler) and child.name:
            writes.add(child.name)
        if isinstance(child, (ast.MatchAs, ast.MatchStar)) and child.name:
            writes.add(child.name)
        if isinstance(child, ast.MatchMapping) and child.rest:
            writes.add(child.rest)
        if isinstance(child, (ast.Import, ast.ImportFrom)):
            writes.update(alias.asname or alias.name.split(".")[0] for alias in child.names)
        if (isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute)
                and child.func.attr in {"update", "setdefault", "pop", "popitem",
                                        "clear", "__setitem__", "__delitem__", "__ior__"}
                and isinstance(child.func.value, ast.Attribute)
                and child.func.value.attr == "__dict__"):
            target = child.func.value.value
            if isinstance(target, ast.Name) and target.id in receiver_names:
                slots.add((target.id, "*"))
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
            if child.func.id in ("exec", "eval", "globals", "locals", "vars"):
                writes.update(receiver_names)
            elif child.func.id in ("setattr", "delattr") and len(child.args) >= 2:
                root, name = child.args[:2]
                if isinstance(root, ast.Name) and root.id in receiver_names:
                    slots.add((root.id, name.value if isinstance(name, ast.Constant)
                               and isinstance(name.value, str) else "*"))
        stack.extend(ast.iter_child_nodes(child))
    return {"parameters": parameters, "receiver": receiver, "method": method,
            "named_method": named_method, "method_context": method_context,
            "writes": writes, "slots": slots, "depth": depth}


def _python_import_frame(node: ast.AST, depth: int) -> dict:
    """Direct unique imports only; writes and conditional bindings refuse."""
    body = getattr(node, "body", ())
    body = body if isinstance(body, list) else (body,)
    direct = {id(child) for child in body}
    imports: dict[str, list[tuple[str, int, int, bool]]] = {}
    bound: set[str] = set()
    definitions: set[str] = set()
    written: set[str] = set()
    opaque = False
    write_counts: dict[str, int] = {}
    direct_from: set[str] = set()
    copy_class_uncertain = False

    def mark(names):
        written.update(names)
        for name in names:
            write_counts[name] = write_counts.get(name, 0) + 1
    # PEP 695 names are AST strings, not Name(Store) children. Record
    # their existing lexical body binding without treating annotation/default
    # evaluation as a new call-owner or flow proof.
    type_parameters: set[str] | None = set()
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        declarations = node.type_params
        if len(declarations) > _SCOPED_IMPORT_CALL_CAP:
            type_parameters = None
        else:
            for parameter in declarations:
                name = getattr(parameter, "name", None)
                if (not isinstance(parameter, (ast.TypeVar, ast.TypeVarTuple, ast.ParamSpec))
                        or not isinstance(name, str) or not name.isidentifier()
                        or len(name.encode("utf-8")) > 4096
                        or name in type_parameters):
                    type_parameters = None
                    break
                type_parameters.add(name)
        # This is an enclosing annotation-scope binding, not a body write.
        # A proven ordinary body-local import/definition takes precedence.
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        args = node.args
        mark([arg.arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)])
        mark([arg.arg for arg in (args.vararg, args.kwarg) if arg is not None])
    stack = list(body)
    while stack:
        child = stack.pop()
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            if not isinstance(child, ast.Lambda):
                bound.add(child.name)
                definitions.add(child.name)
                write_counts[child.name] = write_counts.get(child.name, 0) + 1
            if isinstance(child, ast.ClassDef):
                copy_class_uncertain = True
                namespace_roots, _, uncertain = _python_eager_class_namespace_writes(child)
                mark(namespace_roots)
                opaque |= uncertain
                headers = [*child.decorator_list, *child.bases,
                           *(item.value for item in child.keywords)]
            else:
                arguments = child.args
                annotations = [argument.annotation for argument in (
                    *arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs,
                    *(argument for argument in (arguments.vararg, arguments.kwarg)
                      if argument is not None)) if argument.annotation is not None]
                headers = [*getattr(child, "decorator_list", []),
                           *arguments.defaults,
                           *(item for item in arguments.kw_defaults if item is not None),
                           *annotations]
                result = getattr(child, "returns", None)
                if result is not None:
                    headers.append(result)
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                for nested in ast.walk(child):
                    if isinstance(nested, ast.Nonlocal):
                        mark(nested.names)
            headers.extend(getattr(child, "type_params", ()))
            stack.extend(headers)
            continue
        if isinstance(child, (ast.Import, ast.ImportFrom)):
            for alias in child.names:
                if alias.name == "*":
                    opaque = True
                    continue
                local = alias.asname or (alias.name.split(".")[0]
                                         if isinstance(child, ast.Import) else alias.name)
                target = ((alias.name if alias.asname else alias.name.split(".")[0])
                          if isinstance(child, ast.Import) else
                          "." * child.level + ((child.module + ".") if child.module else "") + alias.name)
                imports.setdefault(local, []).append((target, child.lineno, child.col_offset,
                                                      id(child) in direct))
                bound.add(local)
                write_counts[local] = write_counts.get(local, 0) + 1
                if isinstance(child, ast.ImportFrom) and id(child) in direct:
                    direct_from.add(local)
            continue
        if (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and isinstance(child, ast.AnnAssign) and child.value is None
                and isinstance(child.target, ast.Name)):
            # A local declaration affects lexical ownership but performs no
            # value assignment. Keep annotation effects conservative without
            # mistaking the target's Store AST context for a runtime write.
            bound.add(child.target.id)
            stack.append(child.annotation)
            continue
        if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
            mark([child.id])
        if (isinstance(child, (ast.Attribute, ast.Subscript))
                and isinstance(child.ctx, (ast.Store, ast.Del))):
            target = child
            while isinstance(target, (ast.Attribute, ast.Subscript)):
                target = target.value
            if isinstance(target, ast.Name):
                mark([target.id])
        if (isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute)
                and child.func.attr in {"update", "setdefault", "pop", "popitem",
                                        "clear", "__setitem__", "__delitem__", "__ior__"}
                and isinstance(child.func.value, ast.Attribute)
                and child.func.value.attr == "__dict__"):
            target = child.func.value.value
            while isinstance(target, (ast.Attribute, ast.Subscript)):
                target = target.value
            if isinstance(target, ast.Name):
                mark([target.id])
        if (isinstance(child, ast.Call) and isinstance(child.func, ast.Name)
                and child.func.id in ("setattr", "delattr") and child.args):
            target = child.args[0]
            while isinstance(target, (ast.Attribute, ast.Subscript)):
                target = target.value
            if isinstance(target, ast.Name):
                mark([target.id])
        if isinstance(child, (ast.Global, ast.Nonlocal)):
            mark(child.names)
        if isinstance(child, ast.ExceptHandler) and child.name:
            mark([child.name])
        if isinstance(child, (ast.MatchAs, ast.MatchStar)) and child.name:
            mark([child.name])
        if isinstance(child, ast.MatchMapping) and child.rest:
            mark([child.rest])
        if (isinstance(child, ast.Call) and isinstance(child.func, ast.Name)
                and child.func.id in ("exec", "eval", "globals", "locals", "vars")):
            opaque = True
        stack.extend(ast.iter_child_nodes(child))
    copies = {}
    if (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and not opaque and not copy_class_uncertain):
        for statement in body:
            if (not isinstance(statement, ast.Assign) or len(statement.targets) != 1
                    or not isinstance(statement.targets[0], ast.Name)
                    or not isinstance(statement.value, ast.Name)):
                continue
            destination, source = statement.targets[0].id, statement.value.id
            records = imports.get(source, ())
            if (destination == source or write_counts.get(destination) != 1
                    or destination in imports or destination in definitions
                    or source not in direct_from or source in written
                    or write_counts.get(source) != 1 or source in definitions
                    or len(records) != 1 or not records[0][3]):
                continue
            target, line, column, _ = records[0]
            if (target.startswith(".")
                    or (line, column) >= (statement.lineno, statement.col_offset)):
                continue
            copies[destination] = (target, statement.lineno, statement.col_offset)
    return {"imports": imports, "bound": bound | written, "written": written,
            "opaque": opaque, "depth": depth, "class": isinstance(node, ast.ClassDef),
            "definitions": definitions, "copies": copies,
            "type_parameters": type_parameters}


def _scoped_import_rows_match(sites: list[dict], raw_calls: Any) -> bool:
    """Covered identities must match original rows, before legacy coercion."""
    if not sites:
        return True
    if not isinstance(raw_calls, list):
        return False
    seen = set()
    for site in sites:
        index = site["call_index"]
        if index in seen or index >= len(raw_calls):
            return False
        seen.add(index)
        raw = raw_calls[index]
        if not isinstance(raw, dict):
            return False
        line, chain, caller = raw.get("line"), raw.get("chain"), raw.get("caller")
        if (type(line) is not int or not isinstance(chain, list)
                or not all(isinstance(part, str) for part in chain)
                or (caller is not None and not isinstance(caller, str))
                or (raw.get("receiver_class") is not None
                    and not isinstance(raw["receiver_class"], str))
                or (line, chain, caller) != (site["line"], site["chain"], site["caller"])):
            return False
    return True


def _normalise_scoped_import_channel(data: dict) -> tuple[list[dict], dict | None, bool]:
    """Detect partial channels, retaining v1 for ordinary direct imports."""
    keys = ("scoped_import_calls", "scoped_import_receipt", "scoped_import_loss")
    if not any(key in data for key in keys):
        return [], None, False
    raw = data.get("scoped_import_calls")
    receipt = data.get("scoped_import_receipt")
    version = receipt.get("version") if isinstance(receipt, dict) else None
    valid = (isinstance(receipt, dict) and type(version) is int
             and version in (1, 2) and type(receipt.get("count")) is int
             and 0 <= receipt["count"] <= _SCOPED_IMPORT_CALL_CAP)
    if valid and version == 1:
        valid = set(receipt) == {"version", "count"}
    elif valid:
        valid = (set(receipt) == {"version", "count", "copy_count"}
                 and type(receipt.get("copy_count")) is int
                 and 1 <= receipt["copy_count"] <= receipt["count"])
    sites, loss = _normalise_scoped_import_calls(raw, version if valid else 0)
    if not valid:
        receipt = None
        loss = True
    else:
        receipt = dict(receipt)
        loss |= (not isinstance(raw, list) or len(raw) != receipt["count"]
                 or len(sites) != receipt["count"])
        if version == 2:
            loss |= (sum(site.get("binding_kind") == "function_copy" for site in sites)
                     != receipt["copy_count"])
    return sites, receipt, loss or data.get("scoped_import_loss", False) is not False


def _python_eager_class_global_classmethod_write(node: ast.Module) -> bool:
    """Potential module rebinding during eager class creation.

    Keep class-local names separate from module names, and skip deferred
    callable/generator bodies. Explicit namespace calls decline proof;
    invoked lambda bodies are inspected without treating their locals as globals.
    """
    def headers(child):
        for name, value in ast.iter_fields(child):
            if name == "body":
                continue
            if isinstance(value, ast.AST):
                yield value
            elif isinstance(value, list):
                yield from (item for item in value if isinstance(item, ast.AST))

    pending = [node]
    while pending:
        owner = pending.pop()
        declared = written = opaque = False
        stack = [(child, False) for child in owner.body]
        while stack:
            child, implicit = stack.pop()
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Lambda):
                stack.extend((item, implicit) for item in headers(child.func))
                stack.append((child.func.body, True))
                stack.extend((item, implicit) for item in child.args)
                stack.extend((item.value, implicit) for item in child.keywords)
                continue
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                if (not implicit and not isinstance(child, ast.Lambda)
                        and child.name == "classmethod"):
                    written = True
                if isinstance(child, ast.ClassDef):
                    pending.append(child)
                stack.extend((item, implicit) for item in headers(child))
                continue
            if isinstance(child, ast.GeneratorExp):
                if child.generators:
                    stack.append((child.generators[0].iter, implicit))
                continue
            if isinstance(child, (ast.ListComp, ast.SetComp, ast.DictComp)):
                stack.extend((item, True) for item in ast.iter_child_nodes(child))
                continue  # iteration targets do not bind this class scope
            if not implicit:
                if isinstance(child, ast.Global) and "classmethod" in child.names:
                    declared = True
                if (isinstance(child, ast.Name) and child.id == "classmethod"
                        and isinstance(child.ctx, (ast.Store, ast.Del))):
                    written = True
                if isinstance(child, (ast.Import, ast.ImportFrom)):
                    written |= any(alias.name == "*" or
                                   (alias.asname or alias.name.split(".")[0]) == "classmethod"
                                   for alias in child.names)
                if isinstance(child, ast.ExceptHandler) and child.name == "classmethod":
                    written = True
                if isinstance(child, (ast.MatchAs, ast.MatchStar)) and child.name == "classmethod":
                    written = True
                if isinstance(child, ast.MatchMapping) and child.rest == "classmethod":
                    written = True
            if (isinstance(child, ast.Call) and isinstance(child.func, ast.Name)
                    and (child.func.id in ("exec", "eval", "globals")
                         or (child.func.id == "vars" and (child.args or child.keywords)))):
                opaque = True
            stack.extend((item, implicit) for item in ast.iter_child_nodes(child))
        if isinstance(owner, ast.ClassDef) and (opaque or (declared and written)):
            return True
    return False


def _python_direct_class_method_calls(node: ast.ClassDef) -> set[int]:
    """Negative-only proof for the first direct eager class-body call.

    A plain class's preceding undecorated method definition binds its class
    dictionary, not the module namespace. Unknown prefix effects decline;
    this is not a class binder or a source of exact method targets.
    """
    if (node.bases or node.keywords or node.decorator_list or node.type_params
            or len(node.body) > _SCOPED_IMPORT_CALL_CAP):
        return set()
    definitions: dict[str, list[ast.AST]] = {}
    for statement in node.body:
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = statement.args
            if (statement.decorator_list or statement.returns is not None
                    or statement.type_params or args.defaults
                    or any(value is not None for value in args.kw_defaults)
                    or any(argument.annotation is not None for argument in (
                        *args.posonlyargs, *args.args, *args.kwonlyargs,
                        *((args.vararg,) if args.vararg else ()),
                        *((args.kwarg,) if args.kwarg else ())))):
                return set()
            definitions.setdefault(statement.name, []).append(statement)
            continue
        if isinstance(statement, ast.Pass) or (isinstance(statement, ast.Expr)
                and isinstance(statement.value, ast.Constant)
                and type(statement.value.value) is str):
            continue
        # Any executable prefix, conditional, import, write/delete or nested
        # class ends this tiny proof. No snapshots of future bindings apply.
        if not (isinstance(statement, ast.Expr)
                and isinstance(statement.value, ast.Call)
                and isinstance(statement.value.func, ast.Name)):
            return set()
        call = statement.value
        candidates = definitions.get(call.func.id, ())
        if len(candidates) != 1:
            return set()
        previous = candidates[0]
        end = (getattr(previous, "end_lineno", None),
               getattr(previous, "end_col_offset", None))
        start = (getattr(call, "lineno", None), getattr(call, "col_offset", None))
        if (all(type(value) is int and value >= 0 for value in (*end, *start))
                and end < start):
            return {id(call)}
        return set()
    return set()


class _PythonCallGraph(ast.NodeVisitor):
    """Single-pass AST walk emitting imports + call sites + flags."""

    def __init__(self, content: str = "") -> None:
        self.graph = FileCallGraph()
        self._byte_offsets = [0]
        for line in content.split("\n")[:-1]:  # line-model: UTF-8 offsets into original source include CR bytes before each LF; never normalize this index
            self._byte_offsets.append(self._byte_offsets[-1] + len(line.encode("utf-8")) + 1)
        # Stack of enclosing function names, top is innermost.
        self._enclosing: list[str] = []
        # Stack of enclosing ClassDefs, top is innermost. Used to
        # tag CallSite.receiver_class for ``self.X()`` calls and to
        # register methods on their owning class. The stack supports
        # nested classes; we only consider the innermost element
        # when tagging calls.
        self._class_stack: list[ClassDef] = []
        self._typed_dispatch_tables: set[str] = set()
        self._function_alias_names: frozenset[str] = frozenset()

        self._import_frames: list[dict] = []
        self._import_names: set[str] = set()
        self._copy_names: set[str] = set()
        self._mutable_import_names: set[str] = set()
        self._implicit_depth = 0
        self._type_alias_depth = 0
        self._receiver_frames: list[dict] = []
        self._named_receiver_methods: set[int] = set()
        self._class_enclosing_depths: list[int] = []
        self._direct_class_method_calls: list[set[int]] = []
        self._class_name_counts: dict[str, int] = {}
        self._named_classes_complete = True
        self._named_methods_complete = True
        self._eager_comprehensions: set[int | None] = set()
        self._classmethod_global_write_possible = False

    def visit_Module(self, node: ast.Module) -> None:
        from core.inventory.python_function_aliases import collect_function_aliases

        self._typed_dispatch_tables = _stable_annotated_dispatch_tables(node)
        aliases = collect_function_aliases(node)
        self.graph.function_aliases = aliases.aliases
        self._function_alias_names = aliases.opaque_names
        if aliases.incomplete:
            # Fact admission is incomplete, not evidence that omitted aliases
            # have no calls. No synthetic invocation or caller is invented.
            self.graph.unresolved_parse_incomplete = True
            self.graph.indirection.add(INDIRECTION_INCOMPLETE_PARSE)
        self._classmethod_global_write_possible = _python_eager_class_global_classmethod_write(node)
        self._import_frames = [_python_import_frame(node, 0)]
        for child in ast.walk(node):
            if isinstance(child, ast.ClassDef):
                if child.name in self._class_name_counts:
                    self._class_name_counts[child.name] = 2
                elif len(self._class_name_counts) < _SCOPED_IMPORT_CALL_CAP:
                    self._class_name_counts[child.name] = 1
                else:
                    self._named_classes_complete = False
            if isinstance(child, (ast.Global, ast.Nonlocal)):
                self._mutable_import_names.update(child.names)
            if isinstance(child, (ast.Import, ast.ImportFrom)):
                for alias in child.names:
                    if alias.name != "*":
                        self._import_names.add(alias.asname or
                            (alias.name.split(".")[0] if isinstance(child, ast.Import) else alias.name))
        for owner in node.body:
            if (not self._named_classes_complete or not self._named_methods_complete
                    or not isinstance(owner, ast.ClassDef) or owner.decorator_list
                    or owner.bases or owner.keywords
                    or self._class_name_counts.get(owner.name) != 1):
                continue
            if not any(
                    isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and not item.decorator_list
                    and item.name not in {"__new__", "__init_subclass__", "__class_getitem__"}
                    and (item.args.posonlyargs or item.args.args)
                    and [*item.args.posonlyargs, *item.args.args][0].arg not in ("self", "cls")
                    for item in owner.body):
                continue
            method_names = set()
            ambiguous = False
            pending = list(owner.body)
            while pending:
                item = pending.pop()
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    if item.name in method_names:
                        ambiguous = True
                        break
                    if len(method_names) >= _SCOPED_IMPORT_CALL_CAP:
                        self._named_methods_complete = False
                        self._named_receiver_methods.clear()
                        break
                    method_names.add(item.name)
                    continue
                if not isinstance(item, ast.Lambda):
                    pending.extend(ast.iter_child_nodes(item))
            bindings = _python_import_frame(owner, 0)
            rebound = (bindings["opaque"] or any(
                name in bindings["written"] or name in bindings["imports"]
                for name in method_names))
            del bindings
            if ambiguous or rebound:
                continue
            for method in owner.body:
                if not self._named_methods_complete:
                    break
                if (not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef))
                        or method.decorator_list
                        or method.name in {"__new__", "__init_subclass__", "__class_getitem__"}):
                    continue
                args = [*method.args.posonlyargs, *method.args.args]
                if not args or args[0].arg in ("self", "cls"):
                    continue
                if _normalise_receiver_parameter(
                        args[0].arg, [args[0].arg, "method"], owner.name,
                        method.name, method.lineno) is None:
                    self._named_methods_complete = False
                    self._named_receiver_methods.clear()
                elif len(self._named_receiver_methods) < _SCOPED_IMPORT_CALL_CAP:
                    self._named_receiver_methods.add(id(method))
                else:
                    self._named_methods_complete = False
                    self._named_receiver_methods.clear()
        for child in ast.walk(node):
            if (isinstance(child, ast.Assign) and len(child.targets) == 1
                    and isinstance(child.targets[0], ast.Name)
                    and isinstance(child.value, ast.Name)
                    and child.value.id in self._import_names):
                self._copy_names.add(child.targets[0].id)
        self.generic_visit(node)
        if (self._import_names or self._copy_names or self.graph.scoped_import_calls
                or self.graph.scoped_import_loss):
            copy_count = sum(site.get("binding_kind") == "function_copy"
                             for site in self.graph.scoped_import_calls)
            self.graph.scoped_import_receipt = {
                "version": 2 if copy_count else 1,
                "count": len(self.graph.scoped_import_calls),
            }
            if copy_count:
                self.graph.scoped_import_receipt["copy_count"] = copy_count
                for site in self.graph.scoped_import_calls:
                    site.setdefault("binding_kind", "import")

    def _scoped_function_copy_target(self, chain: list[str], node: ast.Call) -> str | None:
        root = chain[0]
        if root not in self._copy_names:
            return None
        if (len(chain) != 1 or root in self._mutable_import_names or self._implicit_depth
                or self._import_frames[-1]["class"]
                or self._import_frames[-1]["depth"] != len(self._enclosing)):
            return ""
        for frame in reversed(self._import_frames):
            if frame["class"] and frame["depth"] < len(self._enclosing):
                # A method/nested callable can close over the compiler's
                # implicit class cell instead of a same-spelled outer import.
                # A nearer explicit local binding was already considered.
                if root == "__class__":
                    return ""
                # Class value locals are skipped in method lookup, but the
                # surrounding generic annotation scope can bind type names.
                if frame["type_parameters"] is None or root in frame["type_parameters"]:
                    return ""
                continue
            if root not in frame["bound"] and not frame["opaque"]:
                if frame["type_parameters"] is None or root in frame["type_parameters"]:
                    return ""
                continue
            record = frame["copies"].get(root)
            if record is None:
                # Preserve independent ordinary imports/definitions with the same spelling.
                if (not frame["opaque"] and root not in frame["written"]
                        and (frame["imports"].get(root) or root in frame["definitions"])):
                    return None
                return ""
            target, line, column = record
            if (frame is self._import_frames[0] or frame["depth"] != len(self._enclosing)
                    or (line, column) >= (node.lineno, node.col_offset)):
                return ""
            return target if len(target) <= 4096 else ""
        return ""

    def _scoped_import_target(self, chain: list[str], node: ast.Call) -> str | None:
        root = chain[0]
        if root not in self._import_names:
            return None
        if (root in self._mutable_import_names or self._implicit_depth
                or self._import_frames[-1]["class"]
                or self._import_frames[-1]["depth"] != len(self._enclosing)):
            return ""
        for frame in reversed(self._import_frames):
            if frame["class"] and frame["depth"] < len(self._enclosing):
                # A method/nested callable can close over the compiler's
                # implicit class cell instead of a same-spelled outer import.
                # A nearer explicit local binding was already considered.
                if root == "__class__":
                    return ""
                # Class value locals are skipped in method lookup, but the
                # surrounding generic annotation scope can bind type names.
                if frame["type_parameters"] is None or root in frame["type_parameters"]:
                    return ""
                continue
            if root not in frame["bound"] and not frame["opaque"]:
                if frame["type_parameters"] is None or root in frame["type_parameters"]:
                    return ""
                continue
            records = frame["imports"].get(root, [])
            if (root in frame["definitions"] and not records
                    and root not in frame["written"] and not frame["opaque"]):
                return None
            exact = (not frame["opaque"] and root not in frame["written"]
                     and root not in frame["definitions"]
                     and len(records) == 1 and records[0][3])
            if not exact:
                return ""
            target, line, column, _direct = records[0]
            # Keep relative levels encoded for the package consumer to validate.
            if frame is not self._import_frames[0]:
                if (frame["depth"] != len(self._enclosing)
                        or (line, column) >= (node.lineno, node.col_offset)):
                    return ""
            dotted = ".".join([target, *chain[1:]])
            return dotted if len(dotted) <= 4096 else ""
        return ""

    def visit_arg(self, node: ast.arg) -> None:
        # Annotation syntax is not the named function's executing body.
        # Preserve raw lexical calls, but give no exact caller authority.
        self._implicit_depth += 1
        try:
            self.generic_visit(node)
        finally:
            self._implicit_depth -= 1

    def _visit_annotation_type_parameter(self, node) -> None:
        # Bounds/defaults belong to lazy annotation scopes, including class
        # type parameters visited outside any function-header traversal.
        self._implicit_depth += 1
        try:
            self.generic_visit(node)
        finally:
            self._implicit_depth -= 1

    visit_TypeVar = _visit_annotation_type_parameter
    visit_TypeVarTuple = _visit_annotation_type_parameter
    visit_ParamSpec = _visit_annotation_type_parameter

    def visit_TypeAlias(self, node: ast.TypeAlias) -> None:
        # Python 3.14 TypeAlias value and type-parameter bounds/defaults are
        # lazy annotation scopes, not the enclosing named function's body.
        # Preserve generic AST observation order (name has no calls), but
        # never turn these raw lexical sites into an exact caller proof.
        self._implicit_depth += 1
        self._type_alias_depth += 1
        try:
            self.generic_visit(node)
        finally:
            self._type_alias_depth -= 1
            self._implicit_depth -= 1

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self.visit(node.args)
        self._implicit_depth += 1
        try:
            self.visit(node.body)
        finally:
            self._implicit_depth -= 1

    def _visit_comprehension(self, node) -> None:
        first = id(node.generators[0]) if node.generators else None
        self._eager_comprehensions.add(first)
        self._implicit_depth += 1
        try:
            self.generic_visit(node)
        finally:
            self._implicit_depth -= 1
            self._eager_comprehensions.discard(first)

    def visit_comprehension(self, node: ast.comprehension) -> None:
        # Preserve the original AST observation order. Only execution-scope
        # metadata changes for the first iterable, which runs eagerly outside.
        self.visit(node.target)
        eager = id(node) in self._eager_comprehensions
        if eager:
            self._implicit_depth -= 1
        try:
            self.visit(node.iter)
        finally:
            if eager:
                self._implicit_depth += 1
        for condition in node.ifs:
            self.visit(condition)

    visit_ListComp = _visit_comprehension
    visit_SetComp = _visit_comprehension
    visit_DictComp = _visit_comprehension
    visit_GeneratorExp = _visit_comprehension

    # ------------------------------------------------------------------
    # Imports
    # ------------------------------------------------------------------

    def visit_Import(self, node: ast.Import) -> None:
        # ``import x``                  → {"x": "x"}
        # ``import x.y``                → {"x": "x"} (the binding is x,
        #                                  not x.y — Python convention)
        # ``import x.y as p``           → {"p": "x.y"}
        for alias in node.names:
            target = alias.name
            if alias.asname is not None:
                self.graph.imports[alias.asname] = target
            else:
                # Bound name is the first component.
                first = target.split(".", 1)[0]
                self.graph.imports[first] = first
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        # ``from x.y import z``         → imports {"z": "x.y.z"}
        # ``from x.y import z as q``    → imports {"q": "x.y.z"}
        # ``from x import *``           → flag wildcard, no map entry
        # ``from . import z``           → relative_imports entry; the
        #                                  resolver in reachability.py
        #                                  resolves the package root
        #                                  from the file's path
        module = node.module or ""
        if node.level and node.level > 0:
            for alias in node.names:
                if alias.name == "*":
                    self.graph.indirection.add(INDIRECTION_WILDCARD_IMPORT)
                    continue
                self.graph.relative_imports.append(
                    (node.level, module, alias.name, alias.asname),
                )
            self.generic_visit(node)
            return
        for alias in node.names:
            if alias.name == "*":
                self.graph.indirection.add(INDIRECTION_WILDCARD_IMPORT)
                continue
            local = alias.asname or alias.name
            qualified = f"{module}.{alias.name}" if module else alias.name
            self.graph.imports[local] = qualified
        self.generic_visit(node)

    # ------------------------------------------------------------------
    # Function-scope tracking
    # ------------------------------------------------------------------

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._handle_function_def(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._handle_function_def(node)

    def _handle_function_def(self, node) -> None:
        method_context = bool(self._class_stack and self._class_enclosing_depths
                              and len(self._enclosing) == self._class_enclosing_depths[-1])
        receiver_method = bool(self._class_stack and not self._enclosing)
        decorators = node.decorator_list
        if decorators:
            receiver_method &= (len(decorators) == 1
                                and isinstance(decorators[0], ast.Name)
                                and decorators[0].id == "classmethod"
                                and not self._classmethod_global_write_possible
                                and not any(
                                    frame["opaque"] or "classmethod" in frame["bound"]
                                    for frame in (self._import_frames[0],
                                                  self._import_frames[-1])))
        # Register as a method on the immediately-enclosing class
        # only when this def is at depth 1 inside the class body.
        # ``_enclosing`` being empty AND ``_class_stack`` non-empty
        # is the "method of current class" case; if ``_enclosing``
        # is non-empty we're a function inside another function /
        # method, not a method of the class.
        if self._class_stack and not self._enclosing:
            self._class_stack[-1].methods.append(
                (node.name, getattr(node, "lineno", 0)),
            )
        # Decorators are evaluated in the ENCLOSING scope (where
        # the def statement appears), not inside the function body.
        # Visit them BEFORE pushing the function name onto
        # ``_enclosing``, otherwise ``@app.route(...)`` looks like
        # a call from inside the decorated function — wrong scope.
        decorator_chains: list[list[str]] = []
        decorator_args: list[CallArgumentFacts | None] = []
        for deco in getattr(node, "decorator_list", []) or []:
            # ``@foo`` → name node
            # ``@foo.bar`` → attribute chain
            # ``@foo(...)`` → Call whose ``.func`` is the chain
            # ``@foo.bar(...)`` → Call whose ``.func`` is the chain
            chain = _decorator_chain(deco)
            if chain is not None:
                decorator_chains.append(chain)
                # Literal-argument facts, index-aligned with the
                # chain list; None marks a bare (non-call) decorator.
                decorator_args.append(
                    _call_argument_facts(deco)
                    if isinstance(deco, ast.Call) else None,
                )
            # Walk the decorator expression in the OUTER scope so
            # any nested calls inside the decorator (e.g.
            # ``@app.route(rule_for("x"))``) attribute to the
            # enclosing function, not the decorated one.
            self.visit(deco)
        # Record decorator chains for this def. The reachability
        # resolver inspects this to flag framework-callable
        # entry points.
        if decorator_chains:
            self.graph.decorated_functions.append(
                DecoratedFunction(
                    name=node.name,
                    line=getattr(node, "lineno", 0),
                    decorators=decorator_chains,
                    decorator_args=decorator_args,
                ),
            )
        # Now push the function name and walk the body. Skip the
        # decorator_list this time — already handled above.
        self._enclosing.append(node.name)
        try:
            # generic_visit walks ``args`` + ``body`` + ``returns``.
            # ``decorator_list`` is also iterated by generic_visit;
            # to avoid double-visit we walk the non-decorator
            # children explicitly.
            #
            # ``type_params`` is PEP 695 (Python 3.12+) — covers
            # ``def f[T: bound_call()](...)``. The bound expression
            # is evaluated in the enclosing scope; if we don't walk
            # it, ``bound_call()`` becomes an invisible call site.
            # ``getattr`` with a default keeps the code working on
            # 3.10/3.11 where the field doesn't exist.
            for child_name in (
                "args", "body", "returns", "type_comment", "type_params",
            ):
                child = getattr(node, child_name, None)
                if child_name == "body":
                    self._import_frames.append(_python_import_frame(node, len(self._enclosing)))
                    self._receiver_frames.append(_python_receiver_frame(
                        node, len(self._enclosing), receiver_method,
                        id(node) in self._named_receiver_methods, method_context))
                annotation_header = child_name in {"returns", "type_params"}
                if annotation_header:
                    self._implicit_depth += 1
                try:
                    if isinstance(child, list):
                        for item in child:
                            self.visit(item)
                    elif child is not None and hasattr(child, "_fields"):
                        self.visit(child)
                finally:
                    if annotation_header:
                        self._implicit_depth -= 1
                    if child_name == "body":
                        self._import_frames.pop()
                        self._receiver_frames.pop()
        finally:
            self._enclosing.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        bases = []
        for b in node.bases:
            base_chain = _attribute_chain(b)
            if base_chain is not None:
                bases.append(".".join(base_chain))
            # Bases that aren't plain name / attribute chains
            # (e.g. ``class X(metaclass_fn())``) are dropped — we
            # can't resolve them and the resolver's narrowing
            # already treats partial/missing bases conservatively.
        cdef = ClassDef(
            name=node.name,
            line=getattr(node, "lineno", 0),
            bases=bases,
            nested=bool(self._class_stack) or bool(self._enclosing),
        )
        self.graph.classes.append(cdef)
        self._class_stack.append(cdef)
        self._class_enclosing_depths.append(len(self._enclosing))
        self._import_frames.append(_python_import_frame(node, len(self._enclosing)))
        self._direct_class_method_calls.append(
            _python_direct_class_method_calls(node) if len(self._class_stack) == 1 else set())
        try:
            self.generic_visit(node)
        finally:
            self._direct_class_method_calls.pop()
            self._import_frames.pop()
            self._class_enclosing_depths.pop()
            self._class_stack.pop()

    # ------------------------------------------------------------------
    # Dispatch tables
    # ------------------------------------------------------------------

    def visit_Assign(self, node: ast.Assign) -> None:
        # Module-scope ``NAME = {key: fn, ...}`` dict literals whose
        # values are name / attribute chains — the dict-of-functions
        # dispatch idiom behind ``NAME[k](...)`` calls. Module scope
        # means "not inside any def / class body": the two scope
        # stacks track exactly that, so a table defined under a
        # module-level ``if`` / ``try`` still qualifies (it binds the
        # module namespace at import, same as a bare assignment).
        # Single-Name targets only — tuple unpacking / attribute
        # targets carry too much ambiguity for a useful join key.
        # Values that aren't chains (literals, lambdas, calls) are
        # skipped individually; keys are not recorded (consumers
        # over-approximate to every value). A later assignment to the
        # same name overwrites the earlier harvest — runtime order.
        if (not self._enclosing and not self._class_stack
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Dict)):
            self._record_dispatch_table(node.targets[0].id, node.value)
        # Module-scope ``NAME = Chain(...)`` constructor assignments —
        # the object-binding fact behind instance-receiver joins
        # (``app = Flask(__name__)`` types every later ``app.<m>``).
        # Same scoping rule as dispatch tables; single-Name targets
        # only.
        if (not self._enclosing and not self._class_stack
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)):
            self._record_constructed(node.targets[0].id, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        # Annotated form of the constructor assignment
        # (``app: Flask = Flask(__name__)``) — common in typed
        # codebases, same binding semantics as the bare form.
        # Closed annotated literal tables share the existing bounded
        # heuristic channel; mutable/shadowed/escaping tables stay opaque.
        if (not self._enclosing and not self._class_stack
                and isinstance(node.target, ast.Name)
                and node.value is not None):
            if node.target.id in self._typed_dispatch_tables and isinstance(node.value, ast.Dict):
                self._record_dispatch_table(node.target.id, node.value)
            self._record_constructed(node.target.id, node.value)
        # Preserve constructor harvesting above and generic AST order below.
        # Only annotation syntax loses ordinary-body execution authority;
        # an assigned value and executable target remain eagerly observed.
        self.visit(node.target)
        self._implicit_depth += 1
        try:
            self.visit(node.annotation)
        finally:
            self._implicit_depth -= 1
        if node.value is not None:
            self.visit(node.value)

    def _record_dispatch_table(self, name: str, value: ast.Dict) -> None:
        chains: list[list[str]] = []
        for item in value.values:
            if len(chains) >= _DISPATCH_TABLE_VALUE_CAP:
                break
            chain = _attribute_chain(item)
            if chain is not None:
                chains.append(chain)
        if chains:
            self.graph.dispatch_tables[name] = chains

    def _record_constructed(self, name: str, value: ast.AST) -> None:
        """Record one module-scope constructor assignment when the
        value is a call on a name/attribute chain. A later
        assignment to the same name overwrites (runtime order); new
        names past the cap are dropped — see _CONSTRUCTED_OBJECT_CAP.
        """
        if not isinstance(value, ast.Call):
            return
        chain = _attribute_chain(value.func)
        if chain is None:
            return
        table = self.graph.constructed_objects
        if name not in table and len(table) >= _CONSTRUCTED_OBJECT_CAP:
            return
        table[name] = ConstructedObject(
            chain=chain,
            line=getattr(value, "lineno", 0),
            args=_call_argument_facts(value),
        )

    # ------------------------------------------------------------------
    # Calls + indirection
    # ------------------------------------------------------------------

    def _named_receiver_candidate(self, chain: list[str]) -> str | None:
        if (len(chain) != 2 or chain[0] in ("self", "cls") or self._implicit_depth
                or not self._receiver_frames or not self._class_stack
                or self._class_stack[-1].nested):
            return None
        frame = self._receiver_frames[-1]
        if (not frame["named_method"] or frame["depth"] != len(self._enclosing)
                or frame["receiver"] != chain[0]):
            return None
        return chain[0]

    def _formal_namespace_shadow(self, chain: list[str]) -> bool:
        if len(chain) != 2 or chain[0] in ("self", "cls") or not self._receiver_frames:
            return False
        frame = self._receiver_frames[-1]
        return bool(frame["method_context"] and frame["depth"] == len(self._enclosing)
                    and chain[0] in frame["parameters"]
                    and (chain[0] in self._class_name_counts
                         or chain[0] in self._import_names
                         or chain[0] in _PYTHON_BUILTIN_NAMES
                         or not self._named_classes_complete
                         or not self._named_methods_complete))

    def _receiver_unbound(self, chain: list[str]) -> bool:
        if (len(chain) != 2 or (chain[0] not in ("self", "cls")
                               and self._named_receiver_candidate(chain) is None)):
            return False
        if (not self._receiver_frames or self._implicit_depth
                or self._receiver_frames[-1]["depth"] != len(self._enclosing)):
            return True
        root, member = chain
        for frame in reversed(self._receiver_frames):
            if (root in frame["writes"] or (root, member) in frame["slots"]
                    or (root, "*") in frame["slots"]):
                return True
            if root in frame["parameters"]:
                return not frame["method"] or frame["receiver"] != root
        return True

    def visit_Call(self, node: ast.Call) -> None:
        chain = _attribute_chain(node.func)
        if isinstance(node.func, ast.Name) and node.func.id in self._function_alias_names:
            _record_unresolved_call(
                self.graph, node, self._enclosing[-1] if self._enclosing else None,
                "function_value_alias", offsets=self._byte_offsets,
            )
        if chain is None:
            # Non-name callee — but ``HANDLERS[key](...)`` (Subscript)
            # is dict-of-functions dispatch, a real opaque-dispatch
            # channel. Without a tail name to narrow, treat it like
            # opaque getattr: any target in the file's reverse
            # closure could be the runtime callee. Other non-name
            # forms have no callable-name signal and retain explicit loss.
            root_chain = None
            if isinstance(node.func, ast.Subscript):
                self.graph.indirection.add(INDIRECTION_BRACKET_DISPATCH)
                # Record the subscript ROOT when it has a static name
                # (``HANDLERS[k](...)`` → ``["HANDLERS"]``) so a graph
                # assembler can join it against ``dispatch_tables``.
                # A rootless subscript (``f()[0](...)``) has nothing
                # to join on — the file-level flag is all we keep.
                root_chain = _attribute_chain(node.func.value)
                if root_chain is not None:
                    self.graph.subscript_calls.append(CallSite(
                        line=getattr(node, "lineno", 0),
                        chain=root_chain,
                        caller=(self._enclosing[-1]
                                if self._enclosing else None),
                    ))
            modeled = isinstance(node.func, ast.Subscript) and root_chain is not None
            if isinstance(node.func, ast.Call):
                inner = _attribute_chain(node.func.func)
                modeled = bool(inner and _is_builtin_call(inner, "getattr", self.graph.imports)
                               and len(node.func.args) >= 2)
            if not modeled:
                caller = self._enclosing[-1] if self._enclosing else None
                reason = "call_result" if isinstance(node.func, ast.Call) else "computed_callee"
                _record_unresolved_call(self.graph, node, caller, reason, offsets=self._byte_offsets)
            self.generic_visit(node)
            return

        # Indirection: getattr(obj, ...)
        # Two sub-cases:
        #   literal:  getattr(obj, "name")    → record "name", flag
        #             stays narrow (only "name" gets uncertain in
        #             reverse closure; unrelated targets in same file
        #             stay claimable).
        #   opaque:   getattr(obj, var_expr)  → no name to record;
        #             ANY target in the file's reverse closure could
        #             be the runtime dispatch — blanket masking.
        # Aliased forms — ``from builtins import getattr as g`` /
        # ``import builtins; builtins.getattr(...)`` — resolved via
        # the file's import map so ``g(obj, …)`` and
        # ``builtins.getattr(obj, …)`` are also seen.
        if _is_builtin_call(chain, "getattr", self.graph.imports) and len(node.args) >= 2:
            second = node.args[1]
            attr_literal: str | None = None
            if (isinstance(second, ast.Constant)
                    and isinstance(second.value, str)):
                self.graph.indirection.add(INDIRECTION_GETATTR)
                self.graph.getattr_targets.add(second.value)
                attr_literal = second.value
            else:
                self.graph.indirection.add(INDIRECTION_GETATTR_OPAQUE)
            # Per-site record keeps the enclosing caller so a graph
            # assembler can attribute a heuristic edge to the
            # dispatching function (the file-scoped sets above can't).
            self.graph.getattr_calls.append((
                getattr(node, "lineno", 0),
                self._enclosing[-1] if self._enclosing else None,
                attr_literal,
            ))

        # Indirection: importlib.import_module("x.y")
        if chain == ["importlib", "import_module"]:
            self.graph.indirection.add(INDIRECTION_IMPORTLIB)
        if chain == ["import_module"]:
            # ``from importlib import import_module`` then bare call.
            qualified = self.graph.imports.get("import_module")
            if qualified == "importlib.import_module":
                self.graph.indirection.add(INDIRECTION_IMPORTLIB)

        # Indirection: __import__("x.y") — also aliased forms.
        if _is_builtin_call(chain, "__import__", self.graph.imports):
            self.graph.indirection.add(INDIRECTION_DUNDER_IMPORT)

        caller = self._enclosing[-1] if self._enclosing else None
        # ``self.foo()`` / ``cls.foo()`` inside a class body — tag
        # with the enclosing class name so the reachability resolver
        # can narrow method_match candidates. Only the length-2
        # case is safe (``self.foo`` resolves on ``self``); longer
        # chains like ``self.x.foo`` route through an attribute of
        # unknown type and shouldn't drive narrowing.
        candidate = self._named_receiver_candidate(chain)
        receiver_unbound = self._receiver_unbound(chain)
        receiver_parameter = candidate if not receiver_unbound else None
        receiver_class = None
        if (self._class_stack and not self._class_stack[-1].nested
                and len(chain) == 2 and (chain[0] in ("self", "cls") or receiver_parameter is not None)):
            receiver_class = self._class_stack[-1].name
        self.graph.calls.append(CallSite(
            line=getattr(node, "lineno", 0),
            chain=chain,
            caller=caller,
            receiver_class=receiver_class,
            receiver_unbound=receiver_unbound,
            receiver_parameter=receiver_parameter,
        ))
        shadow = self._formal_namespace_shadow(chain)
        if shadow and (not self._named_classes_complete or not self._named_methods_complete):
            self.graph.scoped_import_loss = True
        copy_target = (self._scoped_function_copy_target(chain, node)
                       if candidate is None and not shadow else None)
        class_method_binding = (self._direct_class_method_calls
                                and id(node) in self._direct_class_method_calls[-1])
        scoped_target = ("" if self._implicit_depth or candidate is not None or shadow
                         or class_method_binding else
                         copy_target if copy_target is not None else
                         self._scoped_import_target(chain, node))
        if scoped_target is not None:
            if len(self.graph.scoped_import_calls) < _SCOPED_IMPORT_CALL_CAP:
                self.graph.scoped_import_calls.append({
                    "call_index": len(self.graph.calls) - 1,
                    "line": node.lineno, "chain": list(chain), "caller": caller,
                    "import_target": scoped_target,
                })
                if copy_target:
                    self.graph.scoped_import_calls[-1]["binding_kind"] = "function_copy"
            else:
                self.graph.scoped_import_loss = True
        # Registration-shape fact: first positional argument is a
        # literal string AND some argument is function-reference
        # shaped — ``path("users/", views.detail)``,
        # ``app.add_url_rule("/x", view_func=h)``. The extractor
        # records the SHAPE only; whether a site is a real
        # registration is the consumer's import join. Per-file
        # capped — see _STRING_REF_CALL_CAP.
        if (node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and len(self.graph.string_ref_calls)
                < _STRING_REF_CALL_CAP):
            arg_facts = _call_argument_facts(node)
            if arg_facts.has_ref():
                self.graph.string_ref_calls.append(StringRefCall(
                    line=getattr(node, "lineno", 0),
                    chain=chain,
                    caller=caller,
                    args=arg_facts,
                ))
        self.generic_visit(node)


def _is_builtin_call(
    chain: list[str], builtin_name: str, imports: dict[str, str],
) -> bool:
    """Does ``chain`` resolve to a call of the Python builtin
    ``builtin_name`` (``getattr``, ``__import__``, …)?

    Matches three forms:
      - bare:     ``getattr(obj, "x")``               → chain ``["getattr"]``
      - aliased:  ``from builtins import getattr as g; g(obj, "x")``
                  → chain ``["g"]`` + ``imports["g"] == "builtins.getattr"``
      - dotted:   ``import builtins; builtins.getattr(obj, "x")``
                  → chain ``["builtins", "getattr"]``

    Aliased and dotted forms are easy to miss but real: any project
    that shadows a builtin name locally (lint workaround,
    deobfuscation pattern, …) routes its dispatch through this
    aliased path. Catching them keeps the masking signal honest.
    """
    if chain == [builtin_name]:
        return True
    if len(chain) == 1:
        qualified = imports.get(chain[0])
        if qualified == f"builtins.{builtin_name}":
            return True
    return chain == ["builtins", builtin_name]


def _call_argument_facts(node: ast.Call) -> CallArgumentFacts:
    """Harvest the literal / reference argument facts of one call.

    Anything that is neither a bounded literal string, a literal
    string list, a name/attribute chain, nor a call-on-a-chain is
    deliberately NOT recorded — its position stays visible through
    ``arg_count`` (positional) or simply absent (keyword), and
    consumers treat it as dynamic. Over-cap literals degrade the
    same way (see _ARG_STRING_CAP).
    """
    facts = CallArgumentFacts(arg_count=len(node.args))
    for pos, arg in enumerate(node.args[:_ARG_POSITIONAL_CAP]):
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            if len(arg.value) <= _ARG_STRING_CAP:
                facts.string_args.append((pos, arg.value))
            continue
        chain = _attribute_chain(arg)
        if chain is not None:
            facts.ref_args.append((pos, chain))
            continue
        if isinstance(arg, ast.Call):
            call_chain = _attribute_chain(arg.func)
            if call_chain is not None:
                facts.call_ref_args.append((pos, call_chain))
    for kw in node.keywords[:_ARG_KEYWORD_CAP]:
        if kw.arg is None:
            # ``**kwargs`` splat — nothing static to record.
            continue
        value = kw.value
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            if len(value.value) <= _ARG_STRING_CAP:
                facts.kw_strings[kw.arg] = value.value
            continue
        if isinstance(value, (ast.List, ast.Tuple)):
            elements = value.elts[:_ARG_LIST_CAP]
            literals = [
                e.value for e in elements
                if isinstance(e, ast.Constant) and isinstance(e.value, str)
                and len(e.value) <= _ARG_STRING_CAP
            ]
            # Record only when every examined element is a literal —
            # a mixed list is not a usable literal fact (recording
            # the literal half would misstate e.g. an HTTP-method
            # list). First _ARG_LIST_CAP elements examined.
            if literals and len(literals) == len(elements):
                facts.kw_string_lists[kw.arg] = literals
            continue
        chain = _attribute_chain(value)
        if chain is not None:
            facts.kw_refs[kw.arg] = chain
            continue
        if isinstance(value, ast.Call):
            call_chain = _attribute_chain(value.func)
            if call_chain is not None:
                facts.kw_call_refs[kw.arg] = call_chain
    return facts


def _decorator_chain(deco: ast.AST) -> list[str] | None:
    """Return the attribute chain naming a decorator, or ``None``.

    ``@foo``                → ``["foo"]``
    ``@foo.bar``            → ``["foo", "bar"]``
    ``@foo(...)``           → ``["foo"]`` (peel off the call)
    ``@foo.bar(...)``       → ``["foo", "bar"]``
    ``@make_deco()(...)``   → ``None``  (decorator is a call result)
    ``@foo[0]``             → ``None``  (subscript, no name)
    """
    if isinstance(deco, ast.Call):
        return _attribute_chain(deco.func)
    return _attribute_chain(deco)


def _attribute_chain(node: ast.AST) -> list[str] | None:
    """Convert ``foo.bar.baz`` into ``["foo", "bar", "baz"]``.

    Returns ``None`` for non-name callees (function returns,
    subscripts, lambdas, etc.) — those have no qualified name we
    could resolve against an import map.
    """
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return list(reversed(parts))
    return None


# ---------------------------------------------------------------------------
# JavaScript / TypeScript
# ---------------------------------------------------------------------------


def extract_call_graph_javascript(
    content: str, language: str = "javascript", *,
    _tree: Any = None,
) -> FileCallGraph:
    """Walk a JavaScript / TypeScript / TSX source string via
    tree-sitter and return its :class:`FileCallGraph`.

    ``language`` selects the grammar: ``javascript`` →
    tree-sitter-javascript; ``typescript`` / ``tsx`` →
    tree-sitter-typescript (``language_typescript`` / ``language_tsx``).
    Using the JS grammar on typed TS produced ERROR nodes and an empty
    graph (no edges), so TS reachability was blind — pick the matching
    grammar. The node types the walker keys on (``call_expression``,
    ``method_definition``, ``import_statement`` …) are shared across
    both grammars.

    Returns an empty graph when:

      * the matching grammar isn't installed (the inventory builder
        degrades; resolver treats absence as no-evidence)
      * The file is unparseable

    Captures both ES-module imports and CommonJS requires; both
    populate the same ``imports`` map. Default imports
    (``import x from 'foo'``) bind ``x`` to ``foo``; named imports
    (``import { y } from 'foo'``) bind ``y`` to ``foo.y`` —
    matching the Python ``from foo import y`` convention so the
    resolver's chain semantics work unchanged.
    """
    tree = _tree
    if tree is None:
        # Grammar resolution varies by dialect, so this can't route
        # through _ts_tree's module.language convention.
        if language in ("typescript", "tsx"):
            ts_ts = _import_grammar("tree_sitter_typescript")
            if ts_ts is None:
                return _stamp_call_extraction(FileCallGraph(), content)
            language_fn = (ts_ts.language_typescript
                           if language == "typescript" else ts_ts.language_tsx)
        else:
            ts_js = _import_grammar("tree_sitter_javascript")
            if ts_js is None:
                return _stamp_call_extraction(FileCallGraph(), content)
            language_fn = ts_js.language

        try:
            parser = _get_ts_parser(language_fn)
            tree = parser.parse(content.encode("utf-8", errors="replace"))
        except Exception as e:                          # noqa: BLE001
            logger.debug("call_graph: %s parse failed (%s)", language, e)
            return _stamp_call_extraction(FileCallGraph(), content)

    walker = _JsCallGraph(language=language)
    walker.walk(tree.root_node)
    return _stamp_call_extraction(walker.graph, content, tree)


class _JsCallGraph:
    """Single-pass tree-sitter walk emitting imports + call sites
    + indirection flags for one JS / TS file."""

    # Node types per tree-sitter-javascript grammar (also used by
    # tree-sitter-typescript via the same import path).
    _CALL_NODE = "call_expression"
    _IMPORT_NODE = "import_statement"
    _MEMBER_NODE = "member_expression"
    _SUBSCRIPT_NODE = "subscript_expression"
    _IDENT_NODE = "identifier"
    _PROP_IDENT_NODE = "property_identifier"
    _STRING_NODE = "string"
    _STRING_FRAG_NODE = "string_fragment"
    _ARGS_NODE = "arguments"
    _LEX_DECL_NODES = ("lexical_declaration", "variable_declaration")
    _VAR_DECLARATOR_NODE = "variable_declarator"
    _FUNC_NODES = (
        "function_declaration", "function_expression",
        "function", "arrow_function", "method_definition",
        "generator_function_declaration", "generator_function",
    )
    _NEW_NODE = "new_expression"
    _CLASS_DECL = "class_declaration"
    _CLASS_EXPR = "class"  # tree-sitter-js node type for class expressions
    _CLASS_BODY = "class_body"
    _CLASS_HERITAGE = "class_heritage"
    _METHOD_DEF = "method_definition"
    _THIS_NODE = "this"
    _FORMAL_PARAMS = "formal_parameters"
    _PARAM_NODES = ("required_parameter", "optional_parameter")
    _PUBLIC_FIELD = "public_field_definition"
    _TYPE_ANNOTATION = "type_annotation"
    _TYPE_IDENT = "type_identifier"
    _NESTED_TYPE_IDENT = "nested_type_identifier"
    _GENERIC_TYPE = "generic_type"
    _ARRAY_TYPE = "array_type"
    _PROP_IDENT = "property_identifier"

    def __init__(self, *, language: str | None = None) -> None:
        self._language = language
        self.graph = FileCallGraph()
        self._enclosing: list[str] = []
        # Class context for ``class Foo { method() { this.x(); } }``.
        # JS classes are single-inheritance (one ``extends`` target)
        # but mixin patterns mean class_heritage may carry a call
        # expression — we capture the surface identifier when present.
        self._class_stack: list[ClassDef | None] = []
        self._class_expressions: dict[tuple[int, int], ClassDef] = {}
        self._expression_frame = False
        # Typed-dispatch scope tracking (Tier 2). Only TS/TSX carry the
        # type annotations these read; on plain JS they're always absent
        # so receiver_type stays None (no effect). ``_field_types`` is a
        # per-class stack; ``_local_types`` the current function's typed
        # params + locals.
        self._field_types: list[dict[str, str]] = []
        self._local_types: dict[str, str] = {}
        # Negative source facts only: a formal value binding cannot establish
        # that a call root denotes the file's imported namespace/function.
        self._parameter_bindings: list[set[str] | None] = []
        self._parameter_name_count = 0
        self._parameter_headers: list[Any] = []

    def walk(self, node) -> None:
        _drive_visit(self, node)

    def _visit(self, node: Node):
        """Generator visitor (driven by ``_drive_visit``). We push/pop
        the enclosing-function stack on the way down/up so the
        ``CallSite.caller`` field is the innermost NAMED enclosing
        function — anonymous functions / arrows are walked-through
        without affecting the caller attribution."""
        # A parameter decorator belongs to the enclosing definition phase,
        # not its parameter environment. Retain all genuinely outer frames.
        if node.type == "decorator" and self._parameter_headers:
            header = self._parameter_headers[-1]
            parent = node.parent
            own_parameter_decorator = (header is not None and parent is not None
                and (parent == header or (parent.type in self._PARAM_NODES
                                          and parent.parent == header)))
            if own_parameter_decorator:
                own_bindings = self._parameter_bindings.pop()
                if own_bindings is not None:
                    self._parameter_name_count -= len(own_bindings)
                try:
                    for child in node.children:
                        yield child
                finally:
                    self._parameter_bindings.append(own_bindings)
                    if own_bindings is not None:
                        self._parameter_name_count += len(own_bindings)
                return

        if self._language == "javascript" and node.type == self._CLASS_EXPR:
            # Headers execute in the enclosing context. Only an authenticated
            # top-level const binding lends its existing synthetic class owner.
            owner = self._class_expressions.get((node.start_byte, node.end_byte))
            for child in node.children:
                if child.type != self._CLASS_BODY:
                    yield child
                    continue
                saved_expression = self._expression_frame
                self._expression_frame = True
                self._class_stack.append(owner)
                self._field_types.append({})
                try:
                    yield child
                finally:
                    self._field_types.pop()
                    self._class_stack.pop()
                    self._expression_frame = saved_expression
            return

        if node.type in (self._CLASS_DECL, "abstract_class_declaration"):
            # TS class names are ``type_identifier`` (JS uses ``identifier``).
            # Without type_identifier the class was never pushed onto the
            # class stack, so ``this.method()`` calls got no receiver_class and
            # intra-class edges (a reachable method calling a private helper)
            # were lost — every such helper read not_called.
            name_node = self._first_child_of_type(
                node, (self._IDENT_NODE, "type_identifier"),
            )
            if name_node is not None:
                bases: list[str] = []
                heritage = self._first_child_of_type(node, (
                    self._CLASS_HERITAGE,
                ))
                if heritage is not None:
                    # JS: ``extends Foo`` puts the identifier directly in
                    # class_heritage. TS wraps bases in ``extends_clause`` /
                    # ``implements_clause`` (type_identifier children), so a
                    # TS ``class C extends B implements I`` was capturing NO
                    # bases at all — CHA never saw the hierarchy, so virtual-
                    # dispatch overrides in TS read not_called. Capture direct
                    # identifiers AND the clause-wrapped extends/implements
                    # type names.
                    base_node_types = (self._IDENT_NODE, "type_identifier")
                    for hc in heritage.children:
                        if hc.type in base_node_types:
                            bases.append(hc.text.decode())
                        elif hc.type in ("extends_clause", "implements_clause"):
                            bases.extend(gc.text.decode() for gc in hc.children if gc.type in base_node_types)
                cdef = ClassDef(
                    name=name_node.text.decode(),
                    line=node.start_point[0] + 1,
                    bases=bases,
                    nested=bool(self._class_stack) or bool(self._enclosing),
                )
                self.graph.classes.append(cdef)
                saved_expression = self._expression_frame
                self._expression_frame = False
                self._class_stack.append(cdef)
                # Pre-scan typed fields (TS) so a field used before its
                # textual declaration still resolves (Tier 2).
                body = self._first_child_of_type(node, (self._CLASS_BODY,))
                self._field_types.append(self._collect_field_types(body))
                try:
                    for child in node.children:
                        yield child
                finally:
                    self._class_stack.pop()
                    self._field_types.pop()
                    self._expression_frame = saved_expression
                return
            # Anon class — recurse without push.
            for child in node.children:
                yield child
            return

        if node.type in self._FUNC_NODES:
            saved_class_stack = self._class_stack
            saved_field_types = self._field_types
            direct_expression_method = (
                self._language == "javascript" and node.type == self._METHOD_DEF and node.parent is not None
                and node.parent.type == self._CLASS_BODY
                and node.parent.parent is not None
                and node.parent.parent.type == self._CLASS_EXPR)
            if (self._expression_frame and node.type != "arrow_function"
                    and not direct_expression_method):
                self._class_stack = []
                self._field_types = []
            name = self._function_name(node)
            # Scope the function's typed params (TS) for the duration of
            # its body, for both named and anonymous functions. A nested
            # closure that references an outer-scope var sees no binding
            # (receiver_type None → unresolved → FN-safe).
            saved_locals = self._local_types
            bindings = self._formal_binding_names(node)
            if (len(self._parameter_bindings) >= 64 or bindings is None
                    or self._parameter_name_count + len(bindings) > 2000):
                bindings = None
            parameters = self._first_child_of_type(node, (self._FORMAL_PARAMS,))
            if parameters is None and node.type == "arrow_function":
                parameters = self._first_child_of_type(node, (self._IDENT_NODE,))
            function_body = node.child_by_field_name("body")
            self._local_types = self._collect_param_types(
                self._first_child_of_type(node, (self._FORMAL_PARAMS,)))
            pushed = False
            if name is not None:
                # Register method on the immediate class (only when
                # this is a method_definition, not a nested function
                # or arrow inside a method).
                if (node.type == self._METHOD_DEF
                        and self._class_stack
                        and self._class_stack[-1] is not None
                        and not direct_expression_method
                        and not self._enclosing):
                    self._class_stack[-1].methods.append(
                        (name, node.start_point[0] + 1),
                    )
                self._enclosing.append(name)
                pushed = True
            try:
                for child in node.children:
                    if child != parameters and child != function_body:
                        # Computed keys/decorators/types are enclosing-context
                        # observations; the new own formal frame does not exist.
                        if self._expression_frame:
                            header_classes = self._class_stack
                            header_fields = self._field_types
                            self._class_stack = []
                            self._field_types = []
                            try:
                                yield child
                            finally:
                                self._class_stack = header_classes
                                self._field_types = header_fields
                        else:
                            yield child
                        continue
                    self._parameter_bindings.append(bindings)
                    self._parameter_headers.append(parameters if child == parameters else None)
                    if bindings is not None:
                        self._parameter_name_count += len(bindings)
                    try:
                        yield child
                    finally:
                        ended_bindings = self._parameter_bindings.pop()
                        self._parameter_headers.pop()
                        if ended_bindings is not None:
                            self._parameter_name_count -= len(ended_bindings)
            finally:
                if pushed:
                    self._enclosing.pop()
                self._local_types = saved_locals
                self._class_stack = saved_class_stack
                self._field_types = saved_field_types
            return

        # Top-level shapes we care about. Calls come first because
        # an import_statement can't contain a call (and we never
        # want to emit imports as calls).
        if node.type == self._IMPORT_NODE:
            self._visit_import(node)
            # Don't descend further; nothing useful inside.
            return

        if node.type in self._LEX_DECL_NODES:
            self._visit_lex_decl(node)
            # Bind typed locals in source order (TS ``const x: T = …``).
            self._local_types.update(self._collect_local_types(node))
            # Continue descent so calls / functions inside (e.g.
            # ``const x = foo()`` — the ``foo()`` call) are seen.

        if node.type == self._CALL_NODE:
            self._visit_call(node)
            # Descend into args to capture nested calls.

        if node.type == self._NEW_NODE:
            # ``new Function("...")`` compiles code at runtime whether
            # invoked immediately or assigned and called later
            # (``const f = new Function(...); f()``) — flag eval-style
            # at CONSTRUCTION so the assigned-then-called form (the
            # common style) keeps its masking flag. The immediate-
            # invocation case in _visit_call is a harmless re-add.
            cls = self._first_child_of_type(node, (self._IDENT_NODE,))
            if cls is not None and cls.text.decode() == "Function":
                self.graph.indirection.add(INDIRECTION_EVAL)

        for child in node.children:
            yield child

    # ------------------------------------------------------------------
    # Imports
    # ------------------------------------------------------------------

    def _visit_import(self, node) -> None:
        """``import x from 'foo'`` / ``import { y, z as zz } from 'foo'``
        / ``import * as p from 'foo'`` / mixed forms."""
        # First ``string`` child holds the module name.
        module = self._import_module_name(node)
        if not module:
            return
        clause = self._first_child_of_type(node, ("import_clause",))
        if clause is None:
            return
        for c in clause.children:
            if c.type == self._IDENT_NODE:
                # Default import: ``import x from 'foo'`` → bind x
                # to the whole module.
                self.graph.imports[c.text.decode()] = module
            elif c.type == "named_imports":
                for spec in c.children:
                    if spec.type != "import_specifier":
                        continue
                    self._add_named_import(spec, module)
            elif c.type == "namespace_import":
                # ``import * as p from 'foo'`` — last identifier is
                # the bound name.
                last_id = self._last_child_of_type(c, (self._IDENT_NODE,))
                if last_id:
                    self.graph.imports[last_id.text.decode()] = module

    def _add_named_import(self, spec, module: str) -> None:
        """``y`` → bind y to ``module.y``;
        ``z as zz`` → bind zz to ``module.z``."""
        ids = [c for c in spec.children if c.type == self._IDENT_NODE]
        if not ids:
            return
        original = ids[0].text.decode()
        bound = ids[-1].text.decode() if len(ids) > 1 else original
        self.graph.imports[bound] = f"{module}.{original}"

    def _visit_lex_decl(self, node) -> None:
        """``const x = require('foo')`` / ``const { y } = require('foo')``
        / ``const Foo = class extends Bar { ... }``."""
        for declarator in node.children:
            if declarator.type != self._VAR_DECLARATOR_NODE:
                continue
            value = self._declarator_value(declarator)
            if value is None:
                continue
            # ``const Foo = class ... {}`` — synthesise a ClassDef
            # with the LHS identifier as the class name. Bases come
            # from class_heritage; methods from the class_body. We
            # only synthesise metadata here; the walker still
            # descends into the body so calls inside class methods
            # are recorded as call sites (just without class
            # context, since class expressions are anonymous in the
            # grammar and we don't push class_stack from here).
            if value.type == self._CLASS_EXPR:
                target = declarator.children[0] if declarator.children else None
                if (target is not None
                        and target.type == self._IDENT_NODE):
                    self._synthesise_class_from_expr(
                        value, target.text.decode(),
                    )
                    root = node.parent
                    if (self._language == "javascript"
                            and root is not None and root.type == "program"
                            and root.end_byte <= 64 * 1024 and not root.has_error
                            and root.text.isascii() and b"\\u" not in root.text
                            and any(c.type == "const" for c in node.children)
                            and target.text.isascii() and b"\\" not in target.text
                            and not self._class_stack and not self._enclosing):
                        self._class_expressions[(value.start_byte, value.end_byte)] = self.graph.classes[-1]
            module = self._require_module_name(value)
            if module is None:
                continue
            target = declarator.children[0] if declarator.children else None
            if target is None:
                continue
            if target.type == self._IDENT_NODE:
                # ``const x = require('foo')`` → bind x to foo.
                self.graph.imports[target.text.decode()] = module
            elif target.type == "object_pattern":
                # ``const { y, z: zz } = require('foo')`` —
                # destructured names map to module.y / module.z.
                for prop in target.children:
                    if prop.type == "shorthand_property_identifier_pattern":
                        nm = prop.text.decode()
                        self.graph.imports[nm] = f"{module}.{nm}"
                    elif prop.type == "pair_pattern":
                        # ``z: zz`` — alias. Original is a
                        # ``property_identifier`` (the key); alias
                        # is an ``identifier`` (the binding).
                        ids = [
                            c for c in prop.children
                            if c.type in (
                                self._IDENT_NODE, self._PROP_IDENT_NODE,
                            )
                        ]
                        if len(ids) == 2:
                            orig = ids[0].text.decode()
                            alias = ids[1].text.decode()
                            self.graph.imports[alias] = f"{module}.{orig}"

    def _synthesise_class_from_expr(self, cls_node: Node, name: str) -> None:
        """``const Foo = class extends Bar { method() {} };``

        Pulls bases from class_heritage and method names from
        class_body.method_definition. Adds a ClassDef carrying
        ``name`` (taken from the variable_declarator's LHS,
        since class expressions are anonymous in the grammar).
        """
        bases: list[str] = []
        body = None
        for c in cls_node.children:
            if c.type == self._CLASS_HERITAGE:
                bases.extend(hc.text.decode() for hc in c.children if hc.type == self._IDENT_NODE)  # type: ignore[union-attr]
            elif c.type == self._CLASS_BODY:
                body = c
        methods: list[tuple[str, int]] = []
        if body is not None:
            for c in body.children:
                if c.type != self._METHOD_DEF:
                    continue
                m_name = self._first_child_of_type(c, (
                    self._IDENT_NODE, self._PROP_IDENT_NODE,
                    "private_property_identifier",
                ))
                quoted = (self._plain_quoted_method_name(c)
                          if self._language == "javascript" else None)
                if m_name is not None or quoted is not None:
                    methods.append((
                        m_name.text.decode() if m_name is not None else quoted,
                        c.start_point[0] + 1,
                    ))
        self.graph.classes.append(ClassDef(
            name=name,
            line=cls_node.start_point[0] + 1,
            bases=bases,
            methods=methods,
            nested=bool(self._class_stack) or bool(self._enclosing),
        ))

    # ------------------------------------------------------------------
    # Typed-dispatch scope (Tier 2) — TS/TSX only (JS has no annotations)
    # ------------------------------------------------------------------

    def _type_name(self, type_node) -> str | None:
        """Simple type name from a TS type node, or None for predefined
        types (``string``/``number``/``void``) and shapes without a single
        nominal type (unions, literals). ``Array<Foo>`` → ``Array``,
        ``NS.T`` → ``T``, ``Foo[]`` → ``Foo``."""
        if type_node is None:
            return None
        t = type_node.type
        if t == self._TYPE_IDENT:
            return type_node.text.decode("utf-8", errors="replace") or None
        if t == self._NESTED_TYPE_IDENT:
            ident = self._last_child_of_type(type_node, (self._TYPE_IDENT,))
            return ident.text.decode() if ident is not None else None
        if t == self._GENERIC_TYPE:
            base = self._first_child_of_type(
                type_node, (self._TYPE_IDENT, self._NESTED_TYPE_IDENT))
            return self._type_name(base)
        if t == self._ARRAY_TYPE:
            inner = self._first_child_of_type(
                type_node, (self._TYPE_IDENT, self._NESTED_TYPE_IDENT,
                            self._GENERIC_TYPE, self._ARRAY_TYPE))
            return self._type_name(inner)
        return None  # predefined_type / union_type / literal / etc.

    def _annotation_type(self, ann_node) -> str | None:
        """Simple type name from a ``type_annotation`` (``: T``)."""
        if ann_node is None:
            return None
        for c in ann_node.children:
            if c.type != ":":
                return self._type_name(c)
        return None

    def _collect_param_types(self, params_node) -> dict[str, str]:
        out: dict[str, str] = {}
        if params_node is None:
            return out
        for p in params_node.children:
            if p.type not in self._PARAM_NODES:
                continue
            name = self._first_child_of_type(p, (self._IDENT_NODE,))
            tn = self._annotation_type(
                self._first_child_of_type(p, (self._TYPE_ANNOTATION,)))
            if tn and name is not None:
                out[name.text.decode("utf-8", errors="replace")] = tn
        return out

    def _collect_field_types(self, class_body) -> dict[str, str]:
        out: dict[str, str] = {}
        if class_body is None:
            return out
        for member in class_body.children:
            if member.type != self._PUBLIC_FIELD:
                continue
            name = self._first_child_of_type(member, (self._PROP_IDENT,))
            tn = self._annotation_type(
                self._first_child_of_type(member, (self._TYPE_ANNOTATION,)))
            if tn and name is not None:
                out[name.text.decode("utf-8", errors="replace")] = tn
        return out

    def _collect_local_types(self, lex_decl_node) -> dict[str, str]:
        out: dict[str, str] = {}
        for d in lex_decl_node.children:
            if d.type != self._VAR_DECLARATOR_NODE:
                continue
            name = self._first_child_of_type(d, (self._IDENT_NODE,))
            tn = self._annotation_type(
                self._first_child_of_type(d, (self._TYPE_ANNOTATION,)))
            if tn and name is not None:
                out[name.text.decode("utf-8", errors="replace")] = tn
        return out

    def _resolve_receiver_type(self, chain: list[str]) -> str | None:
        """Declared type of a length-2 ``recv.m()`` receiver — local/param
        then enclosing-class field. None for this/super receivers, longer
        chains, or untyped receivers."""
        if len(chain) != 2 or chain[0] in ("this", "super"):
            return None
        recv = chain[0]
        if recv in self._local_types:
            return self._local_types[recv]
        if self._field_types and recv in self._field_types[-1]:
            return self._field_types[-1][recv]
        return None

    # ------------------------------------------------------------------
    # Calls + indirection
    # ------------------------------------------------------------------

    def _visit_call(self, node: Node) -> None:
        """Every ``call_expression``. Detect:

          * Plain ``foo()`` and ``a.b.c()`` → recorded as CallSite.
          * Dynamic ``import(x)`` → ``INDIRECTION_DYNAMIC_IMPORT``.
          * ``require(<var>)`` → ``INDIRECTION_DYNAMIC_IMPORT``
            (string-arg require is already handled in
            ``_visit_lex_decl``).
          * Bracket-dispatch ``obj[<var>](...)`` →
            ``INDIRECTION_BRACKET_DISPATCH``.
          * ``eval(...)``, ``new Function(...)()`` →
            ``INDIRECTION_EVAL``.
        """
        callee = self._call_callee(node)
        if callee is None:
            _record_unresolved_call(self.graph, node, self._enclosing[-1] if self._enclosing else None, "unsupported_expression")
            return

        # Dynamic ``import(...)`` — callee is the keyword.
        if callee.type == "import":
            self.graph.indirection.add(INDIRECTION_DYNAMIC_IMPORT)
            return

        # Subscript dispatch: ``obj[expr](...)``.
        if callee.type == self._SUBSCRIPT_NODE:
            self.graph.indirection.add(INDIRECTION_BRACKET_DISPATCH)
            # Bracket with literal string ``obj["name"]()`` is the
            # JS analog of Python's ``getattr(obj, "name")``.
            # Capture the string for the resolver's
            # ``getattr_targets`` mechanism.
            literal = self._subscript_string_literal(callee)
            if literal is not None:
                self.graph.getattr_targets.add(literal)
            else:
                _record_unresolved_call(self.graph, node, self._enclosing[-1] if self._enclosing else None, "computed_callee")
            return

        # Bare-name and chain calls.
        chain = self._callee_chain(callee)
        if chain is None:
            # ``new Function(...)()`` — outer call has a
            # ``new_expression`` callee. Flag eval-style and skip.
            if callee.type == self._NEW_NODE:
                cls = self._first_child_of_type(callee, (self._IDENT_NODE,))
                if cls is not None and cls.text.decode() == "Function":
                    self.graph.indirection.add(INDIRECTION_EVAL)
                    return
            _record_unresolved_call(self.graph, node, self._enclosing[-1] if self._enclosing else None, "complex_receiver")
            return

        # ``eval('...')`` — bare-name; also flag.
        if chain == ["eval"]:
            self.graph.indirection.add(INDIRECTION_EVAL)

        # ``require(<non-string>)`` — chain `["require"]`. Already
        # flagged for the bracket / dynamic case; here it's the
        # variable-arg require pattern.
        if chain == ["require"] and not self._call_first_arg_is_string(node):
            self.graph.indirection.add(INDIRECTION_DYNAMIC_IMPORT)

        caller = self._enclosing[-1] if self._enclosing else None
        # ``this.foo()`` inside an instance method → narrow to the
        # enclosing class. Unqualified ``foo()`` inside a method
        # does NOT — JS unqualified names resolve through the
        # lexical scope (could be a module-level function, an
        # import, or a closure variable), not via implicit-this.
        # Exactly length 2: in ``this.helper.render()`` the method
        # belongs to the FIELD's class, not the enclosing one — a
        # wrong tag makes the resolver drop the real caller edge.
        receiver_class: str | None = None
        if (self._class_stack and self._class_stack[-1] is not None
                and not self._class_stack[-1].nested
                and self._enclosing
                and len(chain) == 2 and chain[0] == "this"):
            receiver_class = self._class_stack[-1].name
        # Typed dispatch (Tier 2, TS/TSX): declared type of a simple
        # ``recv.m()`` receiver when not a this-call.
        receiver_type = (
            self._resolve_receiver_type(chain)
            if receiver_class is None else None
        )
        self.graph.calls.append(CallSite(
            line=node.start_point[0] + 1,
            chain=chain,
            caller=caller,
            receiver_class=receiver_class,
            argument_identifiers=self._call_identifier_args(node),
            receiver_unbound=self._receiver_binding_unproved(chain),
            receiver_type=receiver_type,
            receiver_unbound=(chain[0] not in ("this", "super")
                              and any(bindings is None or chain[0] in bindings
                                      for bindings in self._parameter_bindings)),
        ))

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _plain_quoted_method_name(node) -> str | None:
        name = node.child_by_field_name("name")
        if (name is None or name.type != "string" or name.has_error
                or name.is_missing or len(name.text) > 258):
            return None
        pieces = name.named_children
        raw = name.text
        if (len(pieces) != 1 or pieces[0].type != "string_fragment"
                or raw[:1] not in (b"'", b'"') or raw[-1:] != raw[:1]
                or raw[1:-1] != pieces[0].text):
            return None
        value = raw[1:-1]
        if (not value or value[0] not in b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$"
                or any(c not in b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$0123456789" for c in value)):
            return None
        return value.decode("ascii")

    def _formal_binding_names(self, node) -> set[str] | None:
        """Bounded simple formal patterns; unknown patterns never prove imports.

        JS parameter bindings scope their initializers as well as the body.
        Only binding positions are read, never default values or type names.
        """
        params = self._first_child_of_type(node, (self._FORMAL_PARAMS,))
        if params is not None:
            pending = [part for part in params.children if part.is_named
                       and part.type not in ("line_comment", "block_comment", "decorator")]
        elif node.type == "arrow_function":
            parameter = self._first_child_of_type(node, (self._IDENT_NODE,))
            if parameter is None:
                return None
            pending = [parameter]
        else:
            return None
        names: set[str] = set()
        visited = 0
        while pending:
            part = pending.pop()
            visited += 1
            if visited > 2000:
                return None
            if part.type in (self._IDENT_NODE, "shorthand_property_identifier_pattern"):
                name = part.text.decode()
                if not name or len(name) > 4096 or "\\" in name:
                    # Binding identifiers can spell Unicode with escapes.
                    # Raw spelling is not canonical identity; do not decode or
                    # let an incomplete frame prove an import unshadowed.
                    return None
                names.add(name)
            elif part.type in ("object_pattern", "array_pattern"):
                pending.extend(child for child in part.children if child.is_named
                               and child.type not in ("line_comment", "block_comment"))
            elif part.type == "pair_pattern":
                components = [child for child in part.children if child.is_named
                              and child.type not in ("line_comment", "block_comment")]
                if len(components) != 2:
                    return None
                pending.append(components[-1])  # The property key is not a value binding.
            elif part.type in (*self._PARAM_NODES, "assignment_pattern", "rest_pattern",
                               "object_assignment_pattern"):
                binding = next((child for child in part.children if child.is_named
                                and child.type not in (self._TYPE_ANNOTATION,
                                    "accessibility_modifier", "line_comment", "block_comment", "decorator")), None)
                if binding is None:
                    return None
                if binding.type != "this":  # TypeScript's erased receiver annotation.
                    pending.append(binding)
            else:
                # Destructuring/other unmodelled formal syntax is incomplete,
                # not evidence that an imported root is unshadowed.
                return None
        return names

    @staticmethod
    def _plain_quoted_method_name(node) -> str | None:
        name = node.child_by_field_name("name")
        if (name is None or name.type != "string" or name.has_error
                or name.is_missing or len(name.text) > 258):
            return None
        pieces = name.named_children
        raw = name.text
        if (len(pieces) != 1 or pieces[0].type != "string_fragment"
                or raw[:1] not in (b"'", b'"') or raw[-1:] != raw[:1]
                or raw[1:-1] != pieces[0].text):
            return None
        value = raw[1:-1]
        if (not value or value[0] not in b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$"
                or any(c not in b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$0123456789" for c in value)):
            return None
        return value.decode("ascii")

    def _function_name(self, node) -> str | None:
        """Best-effort name extraction for a function-shape node.

        ``function foo() {}`` → ``foo``.
        ``method foo() {}``   → ``foo``.
        ``() => {}`` and ``function() {}`` → None.

        Arrow functions and anonymous function expressions don't
        carry a name; their first identifier child is a parameter,
        not the function name. Returning None for those collapses
        ``caller`` to whatever frame is above (or None for
        module-level), which matches operator intuition.
        """
        # Only ``function_declaration`` /
        # ``generator_function_declaration`` / ``method_definition``
        # carry a real name. Arrow functions, function expressions,
        # and anonymous-function nodes don't — their first identifier
        # is a parameter.
        if self._language == "javascript" and node.type == self._METHOD_DEF:
            quoted = self._plain_quoted_method_name(node)
            if quoted is not None:
                return quoted
        named_kinds = (
            "function_declaration",
            "generator_function_declaration",
            "method_definition",
        )
        if node.type not in named_kinds:
            return None
        ident = self._first_child_of_type(
            node, (
                self._IDENT_NODE, self._PROP_IDENT_NODE,
                "private_property_identifier",
            ),
        )
        if ident is not None:
            return ident.text.decode()
        return None

    def _call_callee(self, call_node):
        """The first non-trivia child of a ``call_expression`` is
        the callee. Skip anonymous nodes."""
        for c in call_node.children:
            if c.type == self._ARGS_NODE:
                return None
            if c.is_named:
                return c
        return None

    def _callee_chain(self, callee) -> list[str] | None:
        """Convert a call's callee node into the dotted attribute
        chain. Returns None for non-name callees (subscripts,
        function returns, ``new_expression``, etc.)."""
        if callee is None:
            return None
        if callee.type == "parenthesized_expression":
            # Parentheses retain a direct JS Reference, including the member
            # receiver. Only unwrap a single ordinary name-chain expression;
            # no comma/assignment/optional/TS assertion is a lexical binding.
            parent = callee.parent
            if (parent is not None and parent.type == self._CALL_NODE
                    and any(child.type == "optional_chain" for child in parent.children)):
                return None
            comments = {"comment", "line_comment", "block_comment"}
            while callee.type == "parenthesized_expression":
                if callee.has_error:
                    return None
                inner = None
                for child in callee.named_children:
                    if child.type in comments:
                        continue
                    if inner is not None:
                        return None
                    inner = child
                if inner is None:
                    return None
                callee = inner
            # Validate the newly admitted route only. Keep all existing
            # ungrouped-call observations/uncertainty behavior untouched.
            current = callee
            while current.type == self._MEMBER_NODE:
                obj = current.child_by_field_name("object")
                prop = current.child_by_field_name("property")
                if (current.has_error or obj is None or prop is None
                        or prop.type not in (self._PROP_IDENT_NODE, "private_property_identifier")
                        or b"\\" in prop.text
                        or not any(child.type == "." for child in current.children)
                        or any(child.is_named and child not in (obj, prop)
                               and child.type not in comments for child in current.children)):
                    return None
                current = obj
            if (current.has_error or current.type not in (self._IDENT_NODE, self._THIS_NODE)
                    or b"\\" in current.text):
                return None
        if callee.type == self._IDENT_NODE:
            return [callee.text.decode()]
        if callee.type == self._MEMBER_NODE:
            parts: list[str] = []
            cur = callee
            while cur is not None and cur.type == self._MEMBER_NODE:
                prop = self._last_child_of_type(
                    cur, (self._PROP_IDENT_NODE,
                          "private_property_identifier"),
                )
                if prop is None:
                    return None
                parts.append(prop.text.decode())
                cur = cur.children[0] if cur.children else None
            if cur is not None and cur.type == self._IDENT_NODE:
                parts.append(cur.text.decode())
                return list(reversed(parts))
            if cur is not None and cur.type == self._THIS_NODE:
                # ``this.X.Y()`` — preserve ``this`` as the head so
                # the call site can be tagged with the enclosing
                # class as receiver_class.
                parts.append("this")
                return list(reversed(parts))
            return None
        return None

    def _call_first_arg_is_string(self, call_node) -> bool:
        args = self._first_child_of_type(call_node, (self._ARGS_NODE,))
        if args is None:
            return False
        for c in args.children:
            if c.is_named:
                return c.type == self._STRING_NODE
        return False

    def _call_identifier_args(self, call_node) -> list[str]:
        """Bare-identifier argument names at this call site, in order.

        ``f(handler)`` → ``["handler"]``.
        ``app.get('/x', handler)`` → ``["handler"]`` (string literal
        skipped — only identifiers are recorded).
        ``app.use(mw1, mw2)`` → ``["mw1", "mw2"]``.
        ``f(() => {}, 42)`` → ``[]`` (arrow function not an identifier).
        ``f(obj.method)`` → ``[]`` (member access not a bare ident;
        recorded as a CALL chain elsewhere when invoked but here as
        an argument we conservatively skip — bare references to
        functions defined in the file are the load-bearing case for
        framework-registration detection).

        Used by the resolver to detect function-as-argument
        registration patterns (Express ``app.get(path, handler)``,
        Go ``http.HandleFunc(path, handler)``). Empty list when no
        identifier args present — vast majority of call sites.
        """
        args = self._first_child_of_type(call_node, (self._ARGS_NODE,))
        if args is None:
            return []
        out: list[str] = []
        for c in args.children:
            if not c.is_named:
                continue
            if c.type == self._IDENT_NODE:
                out.append(c.text.decode())
        return out

    def _subscript_string_literal(self, subscript_node) -> str | None:
        """``obj["name"]`` → ``"name"``. Returns None for
        ``obj[var]``."""
        # The subscript_expression children (named) are
        # [object, index]. The index is the second named child.
        named = [c for c in subscript_node.children if c.is_named]
        if len(named) < 2:
            return None
        idx = named[1]
        if idx.type != self._STRING_NODE:
            return None
        # A first fragment is not the literal's complete key when escapes
        # or other named pieces follow it. Keep opaque bracket dispatch,
        # rather than exporting a partial property name as a known target.
        pieces = idx.named_children
        if (idx.has_error or len(pieces) != 1
                or pieces[0].type != self._STRING_FRAG_NODE):
            return None
        raw = idx.text
        frag = pieces[0]
        if (not isinstance(raw, bytes) or len(raw) < 2
                or raw[:1] not in (b"'", b'"') or raw[-1:] != raw[:1]
                or b"\\" in raw[1:-1] or raw[1:-1] != frag.text):
            return None
        return frag.text.decode()

    def _import_module_name(self, import_node) -> str | None:
        """First ``string`` child of an ``import_statement`` carries
        the module path."""
        s = self._first_child_of_type(import_node, (self._STRING_NODE,))
        if s is None:
            return None
        frag = self._first_child_of_type(s, (self._STRING_FRAG_NODE,))
        if frag is None:
            return None
        return frag.text.decode()

    def _declarator_value(self, declarator):
        """The value-expression child of a ``variable_declarator``
        (``= <expr>``). Returns None when no initializer."""
        named = [c for c in declarator.children if c.is_named]
        # First named is the binding (identifier / object_pattern);
        # last is the value (when present).
        if len(named) < 2:
            return None
        return named[-1]

    def _require_module_name(self, value_node) -> str | None:
        """Detect ``require('foo')`` and return ``'foo'``. Anything
        else (including ``require(variable)``) → None."""
        if value_node.type != self._CALL_NODE:
            return None
        callee = self._call_callee(value_node)
        if (callee is None
            or callee.type != self._IDENT_NODE
            or callee.text.decode() != "require"):
            return None
        args = self._first_child_of_type(value_node, (self._ARGS_NODE,))
        if args is None:
            return None
        for c in args.children:
            if not c.is_named:
                continue
            if c.type != self._STRING_NODE:
                # ``require(variable)`` — caller flags as dynamic.
                return None
            frag = self._first_child_of_type(c, (self._STRING_FRAG_NODE,))
            if frag is not None:
                return frag.text.decode()
            return None
        return None

    @staticmethod
    def _first_child_of_type(node, types):
        for c in node.children:
            if c.type in types:
                return c
        return None

    @staticmethod
    def _last_child_of_type(node, types):
        last = None
        for c in node.children:
            if c.type in types:
                last = c
        return last


# ---------------------------------------------------------------------------
# Go
# ---------------------------------------------------------------------------


# Go-specific flag — ``reflect.ValueOf(x).MethodByName(...)`` and
# friends. Any use of the ``reflect`` package's call-by-name surface
# is the analog of Python's ``getattr`` / ``importlib`` dispatch.
INDIRECTION_REFLECT = "reflect"


def _go_bare_binding_names(path: str) -> list[str]:
    """Binding names a bare Go ``import "<path>"`` makes available.

    Go's nominal rule is "the last path segment is the package
    identifier", but two well-known conventions make that wrong
    often enough to bite SCA's function-level reachability on
    real-world Go code:

      * **Versioned modules.** ``github.com/foo/bar/v2`` is a Go-
        modules path-versioning convention. The package name is
        almost always ``bar`` (the pre-version segment), not ``v2``
        — callers write ``bar.SomeFunc(...)``. Bare-last-segment
        binding misses every call to such a package.
      * **Hyphenated dir names.** Go identifiers can't contain
        hyphens, so a package at ``github.com/foo/bar-utils``
        declares its package name without the hyphen (usually
        ``barutils``, sometimes a shorter form). Bare-last-segment
        gives ``"bar-utils"`` which no real Go call site uses.

    Both conventions are common — versioned modules grow with
    every major release post-2019; hyphenated dirs hit any
    multi-word package name. Adding the convention-aware aliases
    converts MISSED call edges into resolved ones without false
    positives (the aliases coexist with the literal last-segment
    binding; the resolver only matches what's actually called).

    Returns a list (LAST segment first, then aliases). Caller
    binds in order without overwriting existing entries — first
    import wins, matching Go's compile-time duplicate-name rule.
    """
    names: list[str] = []
    last = path.rsplit("/", 1)[-1]
    if not last:
        return names

    names.append(last)

    def _hyphen_aliases(segment: str) -> list[str]:
        """Convention aliases for one path segment."""
        aliases: list[str] = []
        # ``go-<name>`` repos declare their package WITHOUT the prefix
        # (go-multierror → package multierror) — the dominant naming
        # convention for go-* modules; without this alias every call
        # into such a package fails to resolve.
        if segment.startswith("go-") and len(segment) > 3:
            aliases.append(segment[3:])
            aliases.append(segment[3:].replace("-", ""))
        # Hyphenated segment: also bind a hyphen-collapsed form (Go
        # identifiers can't contain hyphens).
        if "-" in segment:
            aliases.append(segment.replace("-", ""))
        # De-dup while preserving order (go-x collapses may coincide).
        seen: set[str] = set()
        out: list[str] = []
        for a in aliases:
            if a and a not in seen:
                seen.add(a)
                out.append(a)
        return out

    # Versioned module suffix: also bind the pre-version segment.
    if last.startswith("v") and len(last) > 1 and last[1:].isdigit():
        stripped = path.rsplit("/", 1)[0]
        if stripped:
            pre_v_last = stripped.rsplit("/", 1)[-1]
            if pre_v_last:
                names.append(pre_v_last)
                names.extend(_hyphen_aliases(pre_v_last))

    # gopkg.in-style DOT-VERSIONED segment: ``gopkg.in/yaml.v2``
    # declares package ``yaml`` — the convention for EVERY gopkg.in
    # path (``gopkg.in/<pkg>.vN`` and ``gopkg.in/<user>/<pkg>.vN``),
    # and the ``<name>.vN`` spelling wherever else it appears. The
    # literal last segment (``yaml.v2``) is not a valid Go
    # identifier, so bare-last-segment binding missed every call
    # into such a package. The pre-dot part composes with the
    # hyphen conventions (``go-git.v4`` → ``go-git`` → ``git`` /
    # ``gogit``).
    dot_base, dot, dot_ver = last.rpartition(".")
    if (dot and dot_base and dot_ver.startswith("v")
            and len(dot_ver) > 1 and dot_ver[1:].isdigit()):
        names.append(dot_base)
        names.extend(_hyphen_aliases(dot_base))

    names.extend(_hyphen_aliases(last))

    return names


def extract_call_graph_go(
    content: str, *, _tree: Any = None,
) -> FileCallGraph:
    """Walk a Go source string via tree-sitter and return its
    :class:`FileCallGraph`.

    Returns an empty graph when:

      * tree-sitter or ``tree_sitter_go`` isn't installed
        (the inventory builder degrades; resolver treats absence
        as no-evidence)
      * The file is unparseable

    Go-specific import handling:

      * ``import "fmt"``        → ``{"fmt": "fmt"}`` (last segment
                                   binds; full path is the value).
      * ``import "net/http"``   → ``{"http": "net/http"}``.
      * ``import str "strings"``→ ``{"str": "strings"}`` (alias).
      * ``import . "errors"``   → no map entry; flag wildcard.
      * ``import _ "x"``        → no binding (side-effect only);
                                   not callable, no record.

    The resolver matches OSV symbols like ``net/http.HandlerFunc``
    where the module path includes slashes. Unlike Python's dotted
    paths, Go imports' ``map[name] = full_path`` retains the slash
    so ``http.HandlerFunc(...)`` resolves to ``"net/http" +
    ".HandlerFunc"`` for the resolver's chain comparison.
    """
    tree = _ts_tree(content, "tree_sitter_go", "Go", _tree)
    if tree is None:
        return FileCallGraph(graph_quality_schema=1, quality_losses={"parser_unavailable": 1}, indirection={INDIRECTION_INCOMPLETE_PARSE})
    raw = content.encode("utf-8", errors="replace")
    root = tree.root_node
    source_tree_current = (root.start_byte == 0 and root.end_byte == len(raw) and root.text == raw)
    from core.inventory.extractors import _ts_language
    expected_language = _ts_language("go")
    grammar_current = expected_language is not None and tree.language == expected_language
    walker = _GoCallGraph(raw, grammar_current)
    if not source_tree_current:
        walker._loss("source_tree_mismatch")
    walker.graph.parse_errors = bool(root.has_error)
    if root.has_error:
        walker.graph.indirection.add(INDIRECTION_INCOMPLETE_PARSE)
        walker._loss("parse_error")
    walker.walk(tree.root_node)
    if tree.root_node.has_error:
        walker.graph.parse_errors = True
        walker.graph.indirection.add(INDIRECTION_INCOMPLETE_PARSE)
    graph = _stamp_call_extraction(walker.graph, content, tree)
    if not grammar_current:
        graph.unresolved_parse_incomplete = True
    return graph


class _GoCallGraph:
    """Single-pass tree-sitter walk emitting imports + call sites
    + indirection flags for one Go file."""

    _CALL_NODE = "call_expression"
    _SELECTOR_NODE = "selector_expression"
    _IDENT_NODE = "identifier"
    _PKG_IDENT_NODE = "package_identifier"
    _FIELD_IDENT_NODE = "field_identifier"
    _BLANK_IDENT_NODE = "blank_identifier"
    _IMPORT_DECL_NODE = "import_declaration"
    _IMPORT_SPEC_LIST = "import_spec_list"
    _IMPORT_SPEC = "import_spec"
    _STRING_LIT_NODE = "interpreted_string_literal"
    _RAW_STRING_LIT_NODE = "raw_string_literal"
    _STRING_CONTENT_NODE = "interpreted_string_literal_content"
    _DOT_NODE = "dot"
    _ARG_LIST_NODE = "argument_list"
    _FUNC_DECL_NODE = "function_declaration"
    _METHOD_DECL_NODE = "method_declaration"
    _PKG_CLAUSE_NODE = "package_clause"

    def __init__(self, source: bytes = b"", grammar_current: bool = True) -> None:
        self._grammar_current = grammar_current
        self._source_matches = False
        self.graph = FileCallGraph(graph_quality_schema=1)
        self._source = source
        self._source_sha256 = hashlib.sha256(source).hexdigest()
        self._caller_ids: list[str | None] = []
        self._enclosing: list[str | None] = []
        self._value_bindings: list[set[str]] = []
        self._package_values: set[str] = set()
        self._unique_function_values: set[str] = set()
        self._closed_generic_functions: set[str] = set()
        self._interface_methods: dict[str | None, set[str]] = {}
        self._parameter_methods: list[dict[str | None, set[str]]] = []
        self._value_scopes: list[set[str] | None] = []
        self._active_value_names = 0

    def _loss(self, reason: str) -> None:
        self.graph.quality_losses[reason] = self.graph.quality_losses.get(reason, 0) + 1

    def _token(self, node) -> str | None:
        from core.inventory._go_names import go_token_name
        return go_token_name(node, self._source) if self._source_matches else None

    def _bound_values(self, declaration) -> set[str]:
        """Conservatively retain value shadowing before namespace resolution.

        This does not infer function values or receiver types. A complete raw
        name remains an observation, but a value call has an unknown target.
        """
        names: set[str] = set()
        pending = [declaration]
        while pending:
            node = pending.pop()
            if node is not declaration and node.type in (self._FUNC_DECL_NODE, self._METHOD_DECL_NODE, "func_literal"):
                continue  # each function owns its bindings; avoid nested rescans
            candidates = []
            if node.type in ("parameter_declaration", "variadic_parameter_declaration", "var_spec"):
                candidates = node.children_by_field_name("name")
            elif node.type in ("short_var_declaration", "range_clause", "receive_statement"):
                left = node.child_by_field_name("left")
                if left is not None:
                    candidates = [left] if left.type == self._IDENT_NODE else left.named_children
            for candidate in candidates:
                if candidate.type == self._IDENT_NODE:
                    name = self._token(candidate)
                    if name is not None:
                        names.add(name)
            pending.extend(node.named_children)
        return names

    def _collect_package_values(self, root) -> None:
        """Capture package declarations, without following initializer scopes.

        These are value bindings, not inferred function targets. Keep physical
        name spans so the inventory can join package scope across source files.
        """
        if not self._source_matches or root.type != "source_file":
            return
        from core.inventory._go_names import go_definition_id
        for declaration in root.named_children:
            if declaration.type != "var_declaration":
                continue
            pending = list(declaration.named_children)
            while pending:
                spec = pending.pop()
                if spec.type == "var_spec_list":
                    pending.extend(spec.named_children)
                    continue
                if spec.type != "var_spec":
                    continue
                names = spec.children_by_field_name("name")
                if not names:
                    self._loss("package_binding_identity")
                for token in names:
                    # A blank declaration does not introduce a usable binding.
                    if token.type == self._BLANK_IDENT_NODE or token.text == b"_":
                        continue
                    name = self._token(token)
                    if name is None:
                        self._loss("package_binding_identity")
                        continue
                    self._package_values.add(name)
                    self.graph.definitions.append({
                        "id": go_definition_id(token, self._source_sha256),
                        "name": name, "kind": "package_value",
                        "line_start": token.start_point[0] + 1,
                        "line_end": token.end_point[0] + 1,
                        "start_byte": token.start_byte, "end_byte": token.end_byte,
                    })
                # Do not recurse into values: a func literal may contain local
                # declarations whose scope never extends to the package.

    def _collect_interfaces(self, root) -> None:
        """Only explicit methods on uniquely declared file-local interface types."""
        if not self._source_matches:
            return
        seen: set[str] = set()
        for declaration in root.named_children:
            if declaration.type != "type_declaration":
                continue
            for spec in declaration.named_children:
                name = self._token(spec.child_by_field_name("name"))
                if name is None:
                    continue
                if name in seen:
                    self._interface_methods.pop(name, None)
                    continue
                seen.add(name)
                body = spec.child_by_field_name("type")
                if (spec.type != "type_spec" or spec.has_error
                        or spec.child_by_field_name("type_parameters") is not None
                        or body is None or body.type != "interface_type"):
                    continue
                methods = {method for member in body.named_children
                           if member.type == "method_elem"
                           and (method := self._token(member.child_by_field_name("name"))) is not None}
                self._interface_methods[name] = methods

    def _typed_parameter_methods(self, declaration) -> dict[str | None, set[str]]:
        """A directly typed interface parameter constrains the selected method name.

        Local type declarations or shadowing/rebinding refuse this refinement;
        arbitrary function-valued fields and unknown receiver types stay opaque.
        """
        if (declaration.type != self._FUNC_DECL_NODE or len(self._enclosing) != 1
                or declaration.child_by_field_name("type_parameters") is not None):
            return {}  # receiver/outer generic type shadowing is not resolved here
        parameters = declaration.child_by_field_name("parameters")
        if parameters is None:
            return {}
        result: dict[str | None, set[str]] = {}
        for parameter in parameters.named_children:
            typ = parameter.child_by_field_name("type")
            if typ is None or typ.type != "type_identifier":
                continue
            methods = self._interface_methods.get(self._token(typ))
            if not methods:
                continue
            for token in parameter.children_by_field_name("name"):
                name = self._token(token)
                if name is not None:
                    result[name] = methods
        pending = list(declaration.child_by_field_name("body").named_children) if declaration.child_by_field_name("body") else []
        while pending:
            node = pending.pop()
            if node.type in (self._FUNC_DECL_NODE, self._METHOD_DECL_NODE, "func_literal"):
                continue
            if node.type == "type_declaration":
                return {}  # local type shadowing needs lexical type resolution
            names = []
            if node.type in ("var_spec", "parameter_declaration", "variadic_parameter_declaration"):
                names = node.children_by_field_name("name")
            elif node.type in ("short_var_declaration", "assignment_statement", "range_clause", "receive_statement"):
                left = node.child_by_field_name("left")
                if left is not None:
                    names = [left] if left.type == self._IDENT_NODE else left.named_children
            for token in names:
                result.pop(self._token(token), None)
            pending.extend(node.named_children)
        return result

    def _value_expression(self, expression):
        """Unwrap only bounded, single-child grouping in captured value use.

        Parentheses preserve the value; exceeding this local budget discloses
        loss instead of allowing an unsupported absence conclusion.
        """
        if not self._source_matches:
            return None
        depth = 0
        while expression.type == "parenthesized_expression":
            if depth >= 32 or len(expression.named_children) != 1 or expression.has_error:
                self._loss("value_reference_grouping")
                return None
            expression = expression.named_children[0]
            depth += 1
        return expression

    def _interface_method_value(self, expression) -> bool:
        """An explicit method of an unchanged directly typed interface parameter.

        This recognises a value observation, not an implementation or call target.
        Unknown receivers and function-valued struct fields are not refined.
        """
        if (not self._source_matches or not self._parameter_methods
                or expression.type != self._SELECTOR_NODE):
            return False
        chain = self._callee_chain(expression)
        return bool(chain and len(chain) == 2
                    and chain[1] in self._parameter_methods[-1].get(chain[0], set()))

    def walk(self, node) -> None:
        self._source_tree_current = (node.start_byte == 0 and node.end_byte == len(self._source)
                                     and node.text == self._source)
        self._source_matches = self._grammar_current and self._source_tree_current
        if not self._source_matches:
            self.graph.parse_errors = True
            self.graph.indirection.add(INDIRECTION_INCOMPLETE_PARSE)
            self._loss("source_or_grammar_mismatch")
        self._collect_package_values(node)
        # Only explicit, uniquely named same-file function declarations are
        # candidates. Returned values are observations, never synthetic calls.
        from core.inventory._go_names import go_declaration_name
        counts: dict[str, int] = {}
        generic: set[str] = set()
        # New admission proves its own package namespace without a new binder.
        closed = (self._source_matches and not self.graph.parse_errors
                  and node.type == "source_file" and len(node.named_children) <= 256
                  and all(child.type in {self._PKG_CLAUSE_NODE, self._FUNC_DECL_NODE,
                                         "comment"} for child in node.named_children))
        if self._source_matches:
            for declaration in node.named_children:
                if declaration.type == self._FUNC_DECL_NODE:
                    name = go_declaration_name(declaration, self._source)
                    if name is not None:
                        counts[name] = counts.get(name, 0) + 1
                        if closed and self._one_generic_parameter(declaration):
                            generic.add(name)
        self._unique_function_values = {
            name for name, count in counts.items()
            if count == 1 and name not in self._package_values
        }
        self._closed_generic_functions = (self._unique_function_values & generic
                                         if "int" not in counts else set())
        self._local_function_targets = self._closed_local_function_targets(node)
        self._collect_interfaces(node)
        _drive_visit(self, node)

    def _visit(self, node):
        """Generator visitor (driven by ``_drive_visit``). Push/pop
        enclosing-function stack so ``CallSite.caller`` carries the
        innermost named function."""
        if node.type in (self._FUNC_DECL_NODE, self._METHOD_DECL_NODE, "func_literal"):
            from core.inventory._go_names import go_declaration_name, go_definition_id
            name = (go_declaration_name(node, self._source)
                    if self._source_matches and node.type != "func_literal" else None)
            if name is None:
                self._loss("caller_identity")
            definition_id = go_definition_id(node, self._source_sha256) if name is not None else None
            if definition_id is not None:
                self.graph.definitions.append({"id": definition_id, "name": name, "kind": "function",
                    "line_start": node.start_point[0] + 1, "line_end": node.end_point[0] + 1,
                    "start_byte": node.start_byte, "end_byte": node.end_byte,
                    "method": node.type == self._METHOD_DECL_NODE})
            self._enclosing.append(name)
            self._caller_ids.append(definition_id)
            self._value_bindings.append(self._bound_values(node))
            self._parameter_methods.append(self._typed_parameter_methods(node))
            try:
                yield from self._visit_function_children(node)
            finally:
                self._enclosing.pop()
                self._caller_ids.pop()
                self._value_bindings.pop()
                self._parameter_methods.pop()
            return

        # Header bindings end with the control construct; local block bindings
        # end with that block, rather than poisoning later imported calls.
        if node.type in {
            "block", "if_statement", "for_statement", "expression_switch_statement",
            "type_switch_statement", "communication_case", "expression_case", "type_case",
            "default_case",
        }:
            self._push_value_scope(set() if not node.has_error else None)
            try:
                for child in node.children:
                    yield child
            finally:
                self._pop_value_scope()
            return

        if node.type in {"type_spec", "type_alias"}:
            # A local type name starts at its declared identifier, unlike a
            # variable/constant whose initializer still sees the old binding.
            if self._value_scopes:
                self._bind_value_nodes(node.children_by_field_name("name"), incomplete=node.has_error)
            for child in node.children:
                yield child
            return

        if node.type == self._IMPORT_DECL_NODE:
            self._visit_import(node)
            # Don't recurse inside (no calls / functions live there).
            return

        if node.type == self._PKG_CLAUSE_NODE:
            # Every Go source file starts with ``package <name>``.
            # The package name authoritatively identifies cross-
            # file references; the dir name is NOT canonical.
            # We store the package-as-declared (a single identifier,
            # not the full module path — the latter requires
            # go.mod context which the per-file extractor doesn't
            # have). The reachability resolver combines this with
            # the function name to seed ``qualified_to_internal``.
            pkg_ident = self._first_child_of_type(
                node, (self._PKG_IDENT_NODE, self._IDENT_NODE),
            )
            if pkg_ident is not None:
                try:
                    self.graph.package_name = self._token(pkg_ident)
                    if self.graph.package_name is None:
                        self._loss("package_identity")
                except AttributeError:
                    # tree-sitter Node.text is None on a malformed
                    # package clause — keep walking.
                    pass
            return

        if node.type == "return_statement" and self._source_matches:
            for expression_list in node.named_children:
                expressions = (expression_list.named_children
                               if expression_list.type == "expression_list"
                               else [expression_list])
                for expression in expressions:
                    expression = self._value_expression(expression)
                    if expression is None:
                        continue
                    if self._interface_method_value(expression):
                        self._loss("interface_method_value")
                    if expression.type != self._IDENT_NODE:
                        continue
                    name = self._token(expression)
                    if (name in self._unique_function_values
                            and not any(name in scope for scope in self._value_bindings)):
                        self._loss("returned_function_value")

        if (node.type in ("var_spec", "short_var_declaration", "assignment_statement")
                and self._source_matches):
            value = node.child_by_field_name("value" if node.type == "var_spec" else "right")
            if value is not None:
                expressions = (value.named_children if value.type == "expression_list" else [value])
                for expression in expressions:
                    expression = self._value_expression(expression)
                    if expression is None:
                        continue
                    if self._interface_method_value(expression):
                        self._loss("interface_method_value")
                    if expression.type != self._IDENT_NODE:
                        continue
                    name = self._token(expression)
                    if (name in self._unique_function_values
                            and not any(name in scope for scope in self._value_bindings)):
                        self._loss("stored_function_value")

        if node.type == "literal_element" and self._source_matches:
            parent = node.parent
            is_key = (parent is not None and parent.type == "keyed_element"
                      and parent.child_by_field_name("key") == node)
            if not is_key and len(node.named_children) == 1:
                expression = self._value_expression(node.named_children[0])
                if expression is not None:
                    if self._interface_method_value(expression):
                        self._loss("interface_method_value")
                    if expression.type == self._IDENT_NODE:
                        name = self._token(expression)
                        if (name in self._unique_function_values
                                and not any(name in scope for scope in self._value_bindings)):
                            self._loss("composite_function_value")

        if node.type == self._CALL_NODE:
            self._visit_call(node)
            # Continue recursion to capture nested calls in args.
        elif node.type == "type_conversion_expression":
            proof = self._closed_generic_callee(node)
            if proof is not None:
                self._visit_call(node, generic_callee=proof[0], argument_nodes=proof[1])

        if node.type in {"short_var_declaration", "var_spec", "const_spec", "range_clause"}:
            # Initializers see the old binding. A declared value starts its
            # scope only after the declaration's RHS has been visited.
            for child in node.children:
                yield child
            if self._value_scopes:
                if node.type in {"short_var_declaration", "range_clause"}:
                    if node.type == "range_clause" and not any(c.type == ":=" for c in node.children):
                        return
                    left = node.child_by_field_name("left")
                    names = ((left,) if left is not None and left.type == "identifier"
                             else left.named_children if left is not None else ())
                else:
                    names = node.children_by_field_name("name")
                self._bind_value_nodes(names, incomplete=node.has_error)
            return

        for child in node.children:
            yield child

    # ------------------------------------------------------------------
    # Imports
    # ------------------------------------------------------------------

    def _visit_import(self, node) -> None:
        """Both single (``import "x"``) and block (``import (...)``)
        forms have ``import_spec`` children; for the block form
        wrapped in an ``import_spec_list``."""
        for child in node.children:
            if child.type == self._IMPORT_SPEC:
                self._handle_import_spec(child)
            elif child.type == self._IMPORT_SPEC_LIST:
                for spec in child.children:
                    if spec.type == self._IMPORT_SPEC:
                        self._handle_import_spec(spec)

    def _handle_import_spec(self, spec) -> None:
        """Extract one ``import_spec`` into the imports map.

        Shapes:
          * ``"fmt"``           → bare; bind last-segment of path.
          * ``alias "fmt"``     → alias binding.
          * ``. "errors"``      → dot import; flag wildcard.
          * ``_ "x"``           → blank; no binding.
        """
        if not self._source_matches:
            return
        path = self._import_path(spec)
        if path is None:
            self._loss("import_identity")
            return
        # First non-string named child (if any) is the binding hint.
        binding = None
        for c in spec.children:
            if c.type in (self._STRING_LIT_NODE, self._RAW_STRING_LIT_NODE):
                continue
            if c.is_named:
                binding = c
                break

        if binding is not None:
            if binding.type == self._DOT_NODE:
                # ``. "errors"`` — dot import. The Go analog of
                # ``from x import *``: every exported name from the
                # package becomes available in this file's scope
                # without qualification.
                self.graph.indirection.add(INDIRECTION_WILDCARD_IMPORT)
                return
            if binding.type == self._BLANK_IDENT_NODE:
                # ``_ "..."`` — side-effect-only; no name binding,
                # no calls of this package will appear in this file.
                return
            if binding.type == self._PKG_IDENT_NODE:
                name = self._token(binding)
                if name is None or spec.has_error:
                    self._loss("import_identity")
                else:
                    self.graph.imports[name] = path
                return

        if binding is not None or spec.has_error:
            self._loss("import_identity")
            return
        # Bare import: bind the LAST segment plus convention-aware
        # aliases (versioned modules / hyphenated dirs). Don't
        # overwrite existing bindings — Go's "first import wins"
        # semantics handle real collisions via explicit aliasing.
        for name in _go_bare_binding_names(path):
            if name and name not in self.graph.imports:
                self.graph.imports[name] = path

    def _import_path(self, spec) -> str | None:
        """Pull the string literal out of an import_spec."""
        s = self._first_child_of_type(
            spec, (self._STRING_LIT_NODE, self._RAW_STRING_LIT_NODE),
        )
        if s is None:
            return None
        if s.type == self._RAW_STRING_LIT_NODE:
            # Go import paths are string literals, including raw backtick
            # literals. Raw strings discard carriage returns and perform no
            # escape expansion; do not treat their text as an alias token.
            text = s.text.decode()
            if len(text) < 2 or text[0] != "`" or text[-1] != "`":
                return None
            path = text[1:-1].replace("\r", "")
            return path or None
        # Escape nodes split interpreted literal content. Never use a
        # fragment as the complete import namespace. Decode only a closed
        # ASCII hexadecimal subset from the whole quoted spelling.
        raw = s.text
        if isinstance(raw, bytes) and b"\\" in raw:
            if s.has_error or len(raw) > 4096 or len(raw) < 3 \
                    or raw[:1] != b'"' or raw[-1:] != b'"':
                return None
            decoded = bytearray()
            index = 1
            while index < len(raw) - 1:
                value = raw[index]
                if value == 92:
                    if index + 3 >= len(raw) - 1 or raw[index + 1] != 120:
                        return None
                    digits = raw[index + 2:index + 4]
                    if any(c not in b"0123456789abcdefABCDEF" for c in digits):
                        return None
                    value = int(digits, 16)
                    index += 4
                else:
                    index += 1
                if not (48 <= value <= 57 or 65 <= value <= 90
                        or 97 <= value <= 122 or value in b"/._-~+"):
                    return None
                decoded.append(value)
            path = decoded.decode("ascii")
            if any(part in ("", ".", "..") for part in path.split("/")):
                return None
            return path
        content = self._first_child_of_type(
            s, (self._STRING_CONTENT_NODE,),
        )
        if content is None:
            return None
        return content.text.decode()

    # ------------------------------------------------------------------
    # Calls + indirection
    # ------------------------------------------------------------------

    def _visit_call(self, node: Node, *, generic_callee=None, argument_nodes=None) -> None:
        """Every ``call_expression``. Detect:

          * Plain ``foo()`` and ``a.b.c()`` → recorded as CallSite.
          * Anything reaching through ``reflect.*`` → flag.
          * Calls without exact caller/callee/argument identity are
            retained as unresolved events, never named edges.
        """
        callee = generic_callee if generic_callee is not None else self._call_callee(node)
        chain = ([self._token(callee)] if generic_callee is not None else
                 self._callee_chain(callee) if callee is not None else None)
        # A selected interface method passed as data is not an invocation.
        # Preserve its unclosed callback use without synthesising a call edge.
        for arguments in node.named_children:
            if arguments.type == self._ARG_LIST_NODE:
                for argument in arguments.named_children:
                    argument = self._value_expression(argument)
                    if argument is None:
                        continue
                    if self._interface_method_value(argument):
                        self._loss("interface_method_argument")
                    if argument.type == self._IDENT_NODE:
                        name = self._token(argument)
                        if (name in self._unique_function_values
                                and not any(name in scope for scope in self._value_bindings)):
                            self._loss("function_value_argument")
        original_arguments = (self._original_identifier_args(node, argument_nodes=argument_nodes)
                              if argument_nodes is not None else self._original_identifier_args(node))
        original_caller = self._enclosing[-1] if self._enclosing else None
        original_unknown = bool(self._enclosing) and original_caller is None
        original_reasons = []
        if original_unknown:
            original_reasons.append("caller_identity")
        if chain is None:
            original_reasons.append("callee_unresolved")
        if original_arguments is None:
            original_reasons.append("argument_identity")
        if original_reasons:
            self.graph.unresolved_calls.append(UnresolvedCallSite(
                node.start_point[0] + 1 if self._source_tree_current else 0,
                original_caller, original_unknown, chain or [], original_reasons))
            self.graph.indirection.add(INDIRECTION_UNRESOLVED_CALL)
            _record_unresolved_call(self.graph, node, original_caller, "+".join(original_reasons))
            if self.graph.unresolved_call_observations:
                self.graph.unresolved_call_observations[-1].update(
                    chain=list(chain or []), caller_status=("unknown" if original_unknown else
                          "known" if original_caller is not None else "module"),
                    callee_status="known" if chain else "unknown")
            if original_unknown or chain is None:
                self._loss("caller_identity" if original_unknown else "callee_identity")
                return  # DATA stays in both loss lanes, never a fabricated source edge.
        value_dispatch = bool(chain and (
            any(chain[0] in scope for scope in self._value_bindings)
            or (chain[0] in self._package_values and chain[0] not in self.graph.imports)
        ))
        method_candidate = bool(chain and len(chain) == 2 and self._parameter_methods
                                and chain[1] in self._parameter_methods[-1].get(chain[0], ()))
        if not chain or (value_dispatch and not method_candidate):
            self._loss("callee_identity")

        # Reflect-based dispatch is Go's analog of Python's getattr.
        # ``reflect.ValueOf(...).MethodByName("name").Call(...)`` —
        # any chain with reflect.MethodByName / reflect.Value.Call
        # / reflect.ValueOf.* indicates name-by-string dispatch.
        if chain and chain[0] == "reflect":
            self.graph.indirection.add(INDIRECTION_REFLECT)
            # Still record the call — the chain itself isn't
            # interesting for CVE-symbol matching, but recording it
            # keeps the data shape consistent.

        caller = self._enclosing[-1] if self._enclosing else None
        self.graph.calls.append(CallSite(
            line=node.start_point[0] + 1,
            chain=chain or [],
            caller=caller,
            caller_definition_id=self._caller_ids[-1] if self._caller_ids else None,
            caller_status=("known" if caller is not None else "unknown" if self._enclosing else "module"),
            callee_status="candidate" if method_candidate else "known" if chain and not value_dispatch else "unknown",
            start_byte=node.start_byte, end_byte=node.end_byte,
            go_local_function_target=self._local_function_targets.get((node.start_byte, node.end_byte)),
            argument_identifiers=((self._call_identifier_args(node, argument_nodes=argument_nodes)
                                   if argument_nodes is not None else self._call_identifier_args(node))
                                  if original_arguments is not None else []),
            receiver_unbound=self._receiver_binding_unproved(chain) if chain else False,
        ))

    def _closed_local_function_targets(self, root):
        """Only a closed ordinary two-statement local source-function copy."""
        from core.inventory._go_names import go_declaration_name, go_definition_id
        facts = {}
        if (not self._source_matches or root.has_error or root.has_changes or root.is_missing or root.end_byte > 65536
                or len(root.named_children) > 64
                or any(n.type not in {'package_clause', 'function_declaration', 'comment'} for n in root.named_children)):
            return facts
        declarations = [n for n in root.named_children if n.type == 'function_declaration']
        names = [go_declaration_name(n, self._source) for n in declarations]
        if any(n is None for n in names) or len(names) != len(set(names)):
            return facts
        ordinary = {}
        for name, node in zip(names, declarations):
            parameters = node.child_by_field_name('parameters')
            body = node.child_by_field_name('body')
            if (node.has_error or node.has_changes or node.is_missing
                    or node.child_by_field_name('type_parameters') is not None
                    or node.child_by_field_name('result') is not None
                    or parameters is None or parameters.has_error or parameters.named_children
                    or body is None or body.has_error):
                continue
            ordinary[name] = (node, body)
        for caller, (owner, body) in ordinary.items():
            statements = list(body.named_children)
            if len(statements) == 1 and statements[0].type == 'statement_list':
                statements = list(statements[0].named_children)
            if len(statements) != 2 or statements[0].type != 'short_var_declaration' or statements[1].type != 'expression_statement':
                continue
            declaration, expression = statements
            left = declaration.child_by_field_name('left')
            right = declaration.child_by_field_name('right')
            if left is None or right is None or len(left.named_children) != 1 or len(right.named_children) != 1:
                continue
            alias_node, value_node = left.named_children[0], right.named_children[0]
            if alias_node.type != 'identifier' or value_node.type != 'identifier' or len(expression.named_children) != 1:
                continue
            alias, target = self._token(alias_node), self._token(value_node)
            call = expression.named_children[0]
            callee = self._call_callee(call) if call.type == self._CALL_NODE else None
            args = call.child_by_field_name('arguments') if callee is not None else None
            if (alias is None or alias in names or target not in ordinary
                    or target == caller or ordinary[target][1].named_children
                    or callee is None or callee.type != 'identifier' or self._token(callee) != alias
                    or args is None or args.named_children or call.has_error):
                continue
            fact = _normalise_go_local_function_target({
                'schema': 1, 'source_sha256': self._source_sha256,
                'source_bytes': len(self._source),
                'caller_id': go_definition_id(owner, self._source_sha256),
                'target_id': go_definition_id(ordinary[target][0], self._source_sha256),
                'target_name': target, 'alias': alias,
                'alias_start': declaration.start_byte, 'alias_end': declaration.end_byte,
                'call_start': call.start_byte, 'call_end': call.end_byte})
            if fact is not None:
                facts[(call.start_byte, call.end_byte)] = fact
        return facts

    def _one_generic_parameter(self, declaration) -> bool:
        parameters = declaration.child_by_field_name("type_parameters")
        if (parameters is None or parameters.type != "type_parameter_list"
                or parameters.has_error or parameters.is_missing or parameters.has_changes
                or parameters.child_count > 32
                or parameters.end_byte - parameters.start_byte > 4096):
            return False
        names = []
        for parameter in parameters.named_children:
            if parameter.type == "comment":
                continue
            if parameter.has_error or parameter.is_missing or parameter.has_changes:
                return False
            owned = parameter.children_by_field_name("name")
            if not owned:
                return False
            names.extend(self._token(token) for token in owned)
        return len(names) == 1 and names[0] is not None

    def _closed_generic_callee(self, node):
        # A retained grammar can parse Target[int](1) as a conversion. Only a
        # unique source-owned generic FUNCTION, never a generic type or unknown
        # root, can authorize this extra call. The authentic operand tuple uses
        # both original argument paths; no argument-list node or arity is invented.
        if (not self._source_matches or self.graph.parse_errors
                or not self._enclosing or self._enclosing[-1] is None
                or node.has_error or node.is_missing or node.has_changes
                or node.child_count > 16 or node.end_byte - node.start_byte > 4096
                or not self._closed_generic_functions
                or any(scope is None for scope in self._value_scopes)):
            return None
        typ = node.child_by_field_name("type")
        operand = node.child_by_field_name("operand")
        if (typ is None or typ.type != "generic_type" or typ.has_error
                or typ.is_missing or typ.has_changes or operand is None
                or operand.type != "int_literal" or operand.has_error
                or operand.is_missing or operand.has_changes or operand.child_count):
            return None
        children = [child for child in node.named_children if child.type != "comment"]
        if children != [typ, operand]:
            return None  # Exactly one authentic operand, never a zero-arg shortcut.
        number = operand.text
        if (not isinstance(number, bytes) or not 1 <= len(number) <= 64
                or any(byte < 48 or byte > 57 for byte in number)):
            return None
        candidates = []
        pending = [typ]
        visited = 0
        while pending:
            current = pending.pop()
            visited += 1
            if visited > 32 or current.child_count > 32:
                return None
            if current.start_byte == typ.start_byte:
                name = self._token(current)
                if (name is not None and name.isascii()
                        and name in self._closed_generic_functions
                        and typ.text == name.encode("ascii") + b"[int]"):
                    candidates.append((current, name))
            pending.extend(current.named_children)
        if len(candidates) != 1:
            return None
        callee, name = candidates[0]
        # Unlike the selector-only receiver helper, this also closes BARE roots.
        if (name in self._package_values or name in self.graph.imports
                or any(name in scope or "int" in scope for scope in self._value_bindings)
                or any(name in scope or "int" in scope for scope in self._value_scopes)):
            return None
        return callee, (operand,)

    def _call_callee(self, call_node):
        """First non-trivia named child is the callee."""
        for c in call_node.children:
            if c.type == self._ARG_LIST_NODE:
                return None
            if c.is_named:
                return c
        return None

    def _original_identifier_args(self, call_node, *, argument_nodes=None) -> list[str] | None:
        """Bare-identifier argument names at this call site, in order.

        ``http.HandleFunc("/x", handler)`` → ``["handler"]`` (string
        literal skipped — only identifiers are recorded).
        ``router.GET("/users", listUsers, authMW)`` →
        ``["listUsers", "authMW"]``.
        ``f(struct{}{})`` → ``[]`` (composite literal not an
        identifier).
        ``f(obj.Method)`` → ``[]`` (selector_expression not a bare
        identifier; method values aren't recorded here — the
        load-bearing case for framework-registration detection is
        bare function references defined in the file).

        Used by the resolver to detect function-as-argument
        registration patterns (net/http ``HandleFunc``, gin/echo
        ``GET/POST/...``, chi ``Get/Post/...``). Empty list when no
        identifier args present — vast majority of call sites.
        """
        args = None
        for c in call_node.children:
            if c.type == self._ARG_LIST_NODE:
                args = c
                break
        if args is None and argument_nodes is None:
            return []
        out: list[str] = []
        for c in (args.children if argument_nodes is None else argument_nodes):
            if not c.is_named:
                continue
            if c.type == self._IDENT_NODE:
                name = self._identifier(c)
                if name is None:
                    return None
                out.append(name)
        return out


    def _call_identifier_args(self, call_node, *, argument_nodes=None) -> list[str]:
        """Bare-identifier argument names at this call site, in order.

        ``http.HandleFunc("/x", handler)`` → ``["handler"]`` (string
        literal skipped — only identifiers are recorded).
        ``router.GET("/users", listUsers, authMW)`` →
        ``["listUsers", "authMW"]``.
        ``f(struct{}{})`` → ``[]`` (composite literal not an
        identifier).
        ``f(obj.Method)`` → ``[]`` (selector_expression not a bare
        identifier; method values aren't recorded here — the
        load-bearing case for framework-registration detection is
        bare function references defined in the file).

        Used by the resolver to detect function-as-argument
        registration patterns (net/http ``HandleFunc``, gin/echo
        ``GET/POST/...``, chi ``Get/Post/...``). Empty list when no
        identifier args present — vast majority of call sites.
        """
        args = None
        for c in call_node.children:
            if c.type == self._ARG_LIST_NODE:
                args = c
                break
        if args is None and argument_nodes is None:
            return []
        out: list[str] = []
        for c in (args.children if argument_nodes is None else argument_nodes):
            if not c.is_named:
                continue
            if c.type == self._IDENT_NODE:
                name = self._token(c)
                if (name is None or any(name in scope for scope in self._value_bindings)
                        or (name in self._package_values and name not in self.graph.imports)):
                    self._loss("registration_identity")
                elif len(out) < _ARG_POSITIONAL_CAP:
                    out.append(name)
                else:
                    self._loss("registration_truncated")
        return out

    def _callee_chain(self, callee) -> list[str] | None:
        """``foo`` → ``["foo"]``;
        ``foo.Bar`` → ``["foo", "Bar"]``;
        ``foo.Bar.Baz`` → ``["foo", "Bar", "Baz"]``."""
        # Parentheses preserve the function operand's identity. Unwrap
        # only that grammar node; indexing, function literals and call
        # results must still pass the original static-chain checks.
        while callee.type == "parenthesized_expression":
            children = [child for child in callee.named_children
                        if child.type != "comment"]
            if len(children) != 1:
                return None
            callee = children[0]
        if callee.type == self._IDENT_NODE:
            name = self._token(callee)
            return [name] if name is not None else None
        if callee.type == self._SELECTOR_NODE:
            parts: list[str] = []
            cur = callee
            while cur is not None and cur.type == self._SELECTOR_NODE:
                # ``selector_expression`` → operand + field_identifier.
                # Children order: operand first, then ``.``, then
                # the field. Pull the field; descend into the operand.
                field = self._last_child_of_type(
                    cur, (self._FIELD_IDENT_NODE,),
                )
                if field is None:
                    return None
                name = self._token(field)
                if name is None:
                    return None
                parts.append(name)
                # Operand is the first named child.
                operand = None
                for c in cur.children:
                    if c.is_named:
                        operand = c
                        break
                cur = operand
            if cur is not None and cur.type == self._IDENT_NODE:
                name = self._token(cur)
                if name is None:
                    return None
                parts.append(name)
                return list(reversed(parts))
            return None
        return None

    def _identifier(self, node) -> str | None:
        from ._go_names import source_identifier

        name = source_identifier(node, self._source) if self._source_matches else None
        if name is None:
            self.graph.indirection.add(INDIRECTION_INCOMPLETE_PARSE)
        return name

    # ------------------------------------------------------------------
    # Helpers (shared shape with the JS extractor — duplicated to
    # keep the two walkers loosely coupled)
    # ------------------------------------------------------------------

    @staticmethod
    def _first_child_of_type(node, types):
        for c in node.children:
            if c.type in types:
                return c
        return None

    @staticmethod
    def _last_child_of_type(node, types):
        last = None
        for c in node.children:
            if c.type in types:
                last = c
        return last

    def _visit_function_children(self, node):
        body = node.child_by_field_name("body")
        for child in node.children:
            if child != body:
                yield child
                continue
            self._push_value_scope(set() if not node.has_error else None)
            try:
                for field in ("receiver", "parameters", "result", "type_parameters"):
                    parameters = node.child_by_field_name(field)
                    if parameters is None or parameters.type not in {"parameter_list", "type_parameter_list"}:
                        continue
                    for parameter in parameters.named_children:
                        if parameter.type in {"comment", "line_comment", "block_comment"}:
                            continue
                        self._bind_value_nodes(parameter.children_by_field_name("name"),
                                               incomplete=parameter.has_error)
                yield child
            finally:
                self._pop_value_scope()


    def _push_value_scope(self, names) -> None:
        if len(self._value_scopes) >= 64:
            names = None
        self._value_scopes.append(names)
        if names is not None:
            self._active_value_names += len(names)


    def _pop_value_scope(self) -> None:
        names = self._value_scopes.pop()
        if names is not None:
            self._active_value_names -= len(names)


    def _bind_value_nodes(self, nodes, *, incomplete=False) -> None:
        if not self._value_scopes or self._value_scopes[-1] is None:
            return
        names = self._value_scopes[-1]
        for node in nodes:
            text = node.text
            if (node.type not in {"identifier", "type_identifier", "blank_identifier"}
                    or not isinstance(text, bytes) or len(text) > 4096):
                incomplete = True
                break
            if text == b"_":
                continue
            name = text.decode("utf-8", errors="replace")
            if name not in names:
                if self._active_value_names >= 2000:
                    incomplete = True
                    break
                names.add(name)
                self._active_value_names += 1
        if incomplete:
            self._active_value_names -= len(names)
            self._value_scopes[-1] = None


    def _receiver_binding_unproved(self, chain) -> bool:
        return len(chain) >= 2 and any(
            scope is None or chain[0] in scope for scope in self._value_scopes)



# ---------------------------------------------------------------------------
# Java
# ---------------------------------------------------------------------------


def extract_call_graph_java(
    content: str, *, _tree: Any = None,
) -> FileCallGraph:
    """Walk a Java source string via tree-sitter and return its
    :class:`FileCallGraph`.

    Returns an empty graph when:
      * tree-sitter or ``tree_sitter_java`` isn't installed
      * The file is unparseable

    Java-specific shapes:

      * ``import com.example.Util;`` →
        ``imports["Util"] = "com.example.Util"`` (last
        component binds; full path is the value).
      * ``import static com.example.Helpers.helper;`` →
        ``imports["helper"] = "com.example.Helpers.helper"``
        (static imports bind the symbol directly).
      * ``import com.example.*;`` → flagged as
        ``INDIRECTION_WILDCARD_IMPORT`` (analog of Python
        ``from x import *`` — the bound names are statically
        unknowable).
      * ``Class.forName("x.y.Z")`` →
        ``INDIRECTION_IMPORTLIB`` (Java analog of Python
        ``importlib.import_module``).
      * ``method.invoke(target, args)`` /
        ``Class.getMethod(...).invoke(...)`` →
        ``INDIRECTION_REFLECT`` (reflective method dispatch).

    Documented limitation: Java's dominant call shape is
    instance-method calls where the variable name doesn't match
    the type (``Util util = ...; util.execute()``). The resolver's
    chain matching follows imports, not type-tracking. Operators
    will see correct verdicts for STATIC method calls and
    CLASS-level access (``Util.staticMethod()``,
    ``Cls.method()``) but instance-method calls show the variable
    name in the chain and won't bind to the type's qualified
    name. Same limitation as Go interface dispatch and Python
    method-on-instance — out of scope; CodeQL is the right tool
    when type-aware reachability matters.
    """
    tree = _ts_tree(content, "tree_sitter_java", "Java", _tree)
    if tree is None:
        return _stamp_call_extraction(FileCallGraph(), content)

    walker = _JavaCallGraph()
    walker.walk(tree.root_node)
    return _stamp_call_extraction(walker.graph, content, tree)


class _JavaCallGraph:
    """Single-pass tree-sitter walk emitting imports + call sites
    + indirection flags for one Java file."""

    _METHOD_INVOCATION = "method_invocation"
    _IMPORT_DECL = "import_declaration"
    _PKG_DECL = "package_declaration"
    _SCOPED_IDENT = "scoped_identifier"
    _IDENT = "identifier"
    _FIELD_ACCESS = "field_access"
    _ARG_LIST = "argument_list"
    _METHOD_DECL = "method_declaration"
    _CONSTRUCTOR_DECL = "constructor_declaration"
    _CLASS_DECL = "class_declaration"
    _INTERFACE_DECL = "interface_declaration"
    _RECORD_DECL = "record_declaration"
    _ENUM_DECL = "enum_declaration"
    _SUPERCLASS = "superclass"
    _SUPER_INTERFACES = "super_interfaces"
    _EXTENDS_INTERFACES = "extends_interfaces"
    _TYPE_IDENT = "type_identifier"
    _ASTERISK = "asterisk"
    _STATIC = "static"
    _STRING_LIT = "string_literal"
    _FORMAL_PARAMS = "formal_parameters"
    _FORMAL_PARAM = "formal_parameter"
    _SPREAD_PARAM = "spread_parameter"
    _FIELD_DECL = "field_declaration"
    _LOCAL_VAR_DECL = "local_variable_declaration"
    _VAR_DECLARATOR = "variable_declarator"
    _CLASS_BODY = "class_body"
    _SCOPED_TYPE_IDENT = "scoped_type_identifier"
    _GENERIC_TYPE = "generic_type"
    _ARRAY_TYPE = "array_type"
    _TYPE_NODES = (_TYPE_IDENT, _SCOPED_TYPE_IDENT, _GENERIC_TYPE, _ARRAY_TYPE)

    def __init__(self) -> None:
        self.graph = FileCallGraph()
        self._enclosing: list[str] = []
        # Class-context stack — Java methods always live inside a
        # class. The innermost class is what ``self.method()`` /
        # ``this.method()`` calls dispatch on. Captured for
        # class-aware narrowing parity with Python.
        self._class_stack: list[ClassDef] = []
        # Typed-dispatch scope tracking (Tier 2). ``_field_types`` is a
        # stack parallel to ``_class_stack`` — field name → declared
        # type for the enclosing class (pre-scanned on class entry so a
        # field used before its textual declaration still resolves).
        # ``_local_types`` is the current method's param + local-var
        # name → declared type (reset per method, populated in source
        # order). A length-2 ``recv.m()`` whose ``recv`` resolves here
        # gets ``CallSite.receiver_type``.
        self._field_types: list[dict[str, str | None]] = []
        self._local_types: dict[str, str | None] = {}
        self._formal_bindings: list[set[str] | None] = []

    def walk(self, node) -> None:
        _drive_visit(self, node)

    def _visit(self, node: Node):
        """Generator visitor (driven by ``_drive_visit``). Push/pop
        enclosing-method stack so ``CallSite.caller`` carries the
        innermost named method."""
        if node.type in ("block", "constructor_body"):
            # Local declarations belong to this lexical body. In particular,
            # an inner local may shadow a field, but cannot supply that field's
            # receiver type after the block ends. Preserve enclosing parameters
            # and locals while visiting, then restore exactly their old hints.
            saved_locals = self._local_types
            self._local_types = dict(saved_locals)
            try:
                for child in node.children:
                    yield child
            finally:
                self._local_types = saved_locals
            return

        if node.type == self._METHOD_DECL:
            name = self._first_child_of_type(node, (self._IDENT,))
            method_name = name.text.decode() if name else "<anon>"
            # Register the method on the directly-enclosing class
            # (depth-1 only; nested-class methods stay on the
            # nested class). ``_enclosing`` is empty here because
            # methods aren't nested inside methods in Java.
            if self._class_stack and not self._enclosing:
                self._class_stack[-1].methods.append(
                    (method_name, node.start_point[0] + 1),
                )
            self._enclosing.append(method_name)
            saved_locals = self._local_types
            self._local_types = self._collect_param_types(
                self._first_child_of_type(node, (self._FORMAL_PARAMS,)))
            own_bindings = self._formal_names(
                self._first_child_of_type(node, (self._FORMAL_PARAMS,)))
            body = node.child_by_field_name("body")
            try:
                for child in node.children:
                    if child == body:
                        self._formal_bindings.append(own_bindings)
                        try:
                            yield child
                        finally:
                            self._formal_bindings.pop()
                    else:
                        yield child
            finally:
                self._enclosing.pop()
                self._local_types = saved_locals
            return

        if node.type == self._CONSTRUCTOR_DECL:
            # Constructors use the class name as the identifier.
            name = self._first_child_of_type(node, (self._IDENT,))
            ctor_name = name.text.decode() if name else "<ctor>"
            if self._class_stack and not self._enclosing:
                self._class_stack[-1].methods.append(
                    (ctor_name, node.start_point[0] + 1),
                )
            self._enclosing.append(ctor_name)
            saved_locals = self._local_types
            self._local_types = self._collect_param_types(
                self._first_child_of_type(node, (self._FORMAL_PARAMS,)))
            own_bindings = self._formal_names(
                self._first_child_of_type(node, (self._FORMAL_PARAMS,)))
            body = node.child_by_field_name("body")
            try:
                for child in node.children:
                    if child == body:
                        self._formal_bindings.append(own_bindings)
                        try:
                            yield child
                        finally:
                            self._formal_bindings.pop()
                    else:
                        yield child
            finally:
                self._enclosing.pop()
                self._local_types = saved_locals
            return

        if node.type == self._IMPORT_DECL:
            self._visit_import(node)
            return

        if node.type == self._PKG_DECL:
            # ``package com.foo.bar;`` — the dotted prefix every
            # class in this file lives under. Java's fully-qualified
            # name is ``<package>.<class>`` (and method invocations
            # resolve via the import map + class hierarchy).
            scoped = self._first_child_of_type(node, (
                self._SCOPED_IDENT, self._IDENT,
            ))
            if scoped is not None:
                if scoped.type == self._SCOPED_IDENT:
                    pkg = self._scoped_identifier_text(scoped)
                else:
                    pkg = scoped.text.decode("utf-8", errors="replace")
                if pkg:
                    self.graph.package_name = pkg.strip()
            return

        if node.type in (self._CLASS_DECL, self._INTERFACE_DECL,
                         self._RECORD_DECL, self._ENUM_DECL):
            # Capture for class-aware narrowing. Java's
            # ``superclass`` + ``super_interfaces`` lists are
            # the bases; record them so ancestor resolution at
            # query time can narrow correctly. ``record_declaration``
            # (Java 14+) and ``enum_declaration`` share the same
            # body+heritage shape and host method definitions same
            # as a class.
            name_node = self._first_child_of_type(node, (
                self._IDENT, self._TYPE_IDENT,
            ))
            cls_name = (
                name_node.text.decode("utf-8", errors="replace")
                if name_node is not None else None
            )
            bases: list[str] = []
            for child in node.children:
                if child.type == self._SUPERCLASS:
                    # ``extends Base`` — direct type_identifier child.
                    for sub in child.children:
                        if sub.type in (self._IDENT, self._TYPE_IDENT,
                                        self._SCOPED_IDENT):
                            text = (
                                self._scoped_identifier_text(sub)
                                if sub.type == self._SCOPED_IDENT
                                else sub.text.decode(  # type: ignore[union-attr]
                                    "utf-8", errors="replace",
                                )
                            )
                            if text:
                                bases.append(text)
                elif child.type in (self._SUPER_INTERFACES,
                                    self._EXTENDS_INTERFACES):
                    # ``implements A, B`` (class) or ``extends A, B``
                    # (interface) — both wrap a ``type_list``.
                    for grandchild in child.children:
                        if grandchild.type != "type_list":
                            continue
                        for sub in grandchild.children:
                            if sub.type in (self._IDENT, self._TYPE_IDENT,
                                            self._SCOPED_IDENT):
                                text = (
                                    self._scoped_identifier_text(sub)
                                    if sub.type == self._SCOPED_IDENT
                                    else sub.text.decode(  # type: ignore[union-attr]
                                        "utf-8", errors="replace",
                                    )
                                )
                                if text:
                                    bases.append(text)
            if cls_name:
                cdef = ClassDef(
                    name=cls_name,
                    line=node.start_point[0] + 1,
                    bases=bases,
                    nested=bool(self._class_stack) or bool(self._enclosing),
                )
                self.graph.classes.append(cdef)
                self._class_stack.append(cdef)
                # Pre-scan depth-1 field declarations so a field used in
                # a method before its textual declaration still resolves.
                field_types: dict[str, str | None] = {}
                body = self._first_child_of_type(node, (self._CLASS_BODY,))
                if body is not None:
                    for member in body.children:
                        if member.type == self._FIELD_DECL:
                            field_types.update(self._collect_decl_types(member))
                self._field_types.append(field_types)
                try:
                    for child in node.children:
                        yield child
                finally:
                    self._class_stack.pop()
                    self._field_types.pop()
                return
            # Anon / malformed — recurse without class push
            for child in node.children:
                yield child
            return

        if node.type == self._LOCAL_VAR_DECL:
            # Bind locals in source order; Java requires declare-before-use
            # so a call earlier in the method correctly sees no binding.
            self._local_types.update(self._collect_decl_types(node))
            for child in node.children:
                yield child
            return

        if node.type == self._METHOD_INVOCATION:
            self._visit_call(node)
            # Continue recursion to capture nested calls in args.

        for child in node.children:
            yield child

    # Negative lexical facts only: never infer a package/runtime type from a
    # value. Retain at most 2000 active names, 4096 bytes/name and binding
    # detail for 64 active scopes. Errors/caps use unknown sentinels while raw
    # calls keep walking; selectors then cannot borrow an import identity.
    def _push_value_scope(self, names) -> None:
        if len(self._value_scopes) >= 64:
            names = None
        self._value_scopes.append(names)
        if names is not None:
            self._active_value_names += len(names)

    def _pop_value_scope(self) -> None:
        names = self._value_scopes.pop()
        if names is not None:
            self._active_value_names -= len(names)

    def _bind_value_nodes(self, nodes, *, incomplete=False) -> None:
        if not self._value_scopes or self._value_scopes[-1] is None:
            return
        names = self._value_scopes[-1]
        for node in nodes:
            text = node.text
            if (node.type not in {"identifier", "type_identifier", "blank_identifier"}
                    or not isinstance(text, bytes) or len(text) > 4096):
                incomplete = True
                break
            if text == b"_":
                continue
            name = text.decode("utf-8", errors="replace")
            if name not in names:
                if self._active_value_names >= 2000:
                    incomplete = True
                    break
                names.add(name)
                self._active_value_names += 1
        if incomplete:
            self._active_value_names -= len(names)
            self._value_scopes[-1] = None

    def _visit_function_children(self, node):
        body = node.child_by_field_name("body")
        for child in node.children:
            if child != body:
                yield child
                continue
            self._push_value_scope(set() if not node.has_error else None)
            try:
                for field in ("receiver", "parameters", "result", "type_parameters"):
                    parameters = node.child_by_field_name(field)
                    if parameters is None or parameters.type not in {"parameter_list", "type_parameter_list"}:
                        continue
                    for parameter in parameters.named_children:
                        if parameter.type in {"comment", "line_comment", "block_comment"}:
                            continue
                        self._bind_value_nodes(parameter.children_by_field_name("name"),
                                               incomplete=parameter.has_error)
                yield child
            finally:
                self._pop_value_scope()

    def _receiver_binding_unproved(self, chain) -> bool:
        return len(chain) >= 2 and any(
            scope is None or chain[0] in scope for scope in self._value_scopes)

    # ------------------------------------------------------------------
    # Imports
    # ------------------------------------------------------------------

    def _visit_import(self, node) -> None:
        """``import x.y.Z;`` / ``import static x.y.Z.method;`` /
        ``import x.y.*;``."""
        # Wildcard import — has an ``asterisk`` child.
        has_asterisk = any(
            c.type == self._ASTERISK for c in node.children
        )
        if has_asterisk:
            self.graph.indirection.add(INDIRECTION_WILDCARD_IMPORT)
            return

        # The path is the scoped_identifier child.
        scoped = self._first_child_of_type(node, (self._SCOPED_IDENT,))
        if scoped is None:
            # Single-segment import (rare; e.g.
            # ``import Foo;`` for unnamed-package types).
            simple = self._first_child_of_type(node, (self._IDENT,))
            if simple is not None:
                name = simple.text.decode()
                self.graph.imports[name] = name
            return

        full_path = self._scoped_identifier_text(scoped)
        if not full_path:
            return
        # Bound name = last component.
        last_dot = full_path.rfind(".")
        bound = full_path[last_dot + 1:] if last_dot >= 0 else full_path
        if not bound:
            return
        self.graph.imports[bound] = full_path

    def _scoped_identifier_text(self, node) -> str:
        """Convert a ``scoped_identifier`` subtree to its dotted
        form. Tree-sitter-java emits a left-recursive nested
        structure (``a.b.c`` is ``scoped_identifier(
        scoped_identifier(a, b), c)``); we just take the source
        text which has the right shape."""
        try:
            return node.text.decode().strip()
        except Exception:                           # noqa: BLE001
            return ""

    # ------------------------------------------------------------------
    # Typed-dispatch scope (Tier 2)
    # ------------------------------------------------------------------

    def _type_name(self, type_node) -> str | None:
        """Simple (unqualified) type name from a Java type node, or None
        for primitives / unresolvable shapes. Strips generics + array
        dimensions to the base reference type (``List<Foo>`` → ``List``,
        ``com.x.Handler`` → ``Handler``, ``Foo[]`` → ``Foo``)."""
        if type_node is None:
            return None
        t = type_node.type
        if t == self._TYPE_IDENT:
            name = type_node.text.decode("utf-8", errors="replace")
            if (not name or name == "var"
                    or self._type_parameter_kind_unknown(type_node, name)):
                return None
            return name
        if t == self._SCOPED_TYPE_IDENT:
            txt = type_node.text.decode("utf-8", errors="replace")
            return (txt.rsplit(".", 1)[-1].strip() or None) if txt else None
        if t in (self._GENERIC_TYPE, self._ARRAY_TYPE):
            base = self._first_child_of_type(
                type_node, (self._TYPE_IDENT, self._SCOPED_TYPE_IDENT,
                            self._GENERIC_TYPE, self._ARRAY_TYPE),
            )
            return self._type_name(base)
        return None  # primitives (integral_type/void_type/…) — no dispatch

    def _type_parameter_kind_unknown(self, type_node, name: str) -> bool:
        """Deny a type-variable hint, without inferring its bound or value.

        Only actual enclosing type_parameters containers supply names. An
        incomplete/capped/raw-Unicode container cannot prove a reference-type
        name either. Qualified types and generic arguments are not rewritten.
        """
        current = type_node.parent
        for _ in range(64):
            if current is None:
                return False
            params = self._first_child_of_type(current, ("type_parameters",))
            if params is not None:
                start, end = params.start_byte, params.end_byte
                if (params.has_error or type(start) is not int or type(end) is not int
                        or start < 0 or end < start or end - start > 64 * 1024):
                    return True
                raw = params.text
                if (not isinstance(raw, bytes) or len(raw) != end - start
                        or b"\\u" in raw):
                    return True
                for count, parameter in enumerate(params.named_children):
                    if count >= 2000:
                        return True
                    if parameter.type in ("line_comment", "block_comment"):
                        continue
                    if parameter.type != "type_parameter":
                        return True
                    identifier = self._first_child_of_type(parameter, (self._TYPE_IDENT,))
                    if identifier is None:
                        return True
                    if identifier.text.decode("utf-8", errors="replace") == name:
                        return True
            current = current.parent
        return True  # A capped enclosing scope is unknown, never a named type.

    def _formal_names(self, params_node) -> set[str] | None:
        """Negative imported-root evidence only, not a Java value/type binder."""
        if params_node is None or len(self._formal_bindings) >= 64:
            return None
        # A recovered identifier can omit a Unicode escape that still lives
        # in its original formal container. Admit the complete raw frame,
        # not only the recovered name field. Check geometry BEFORE Node.text
        # copies source bytes; oversized/unverified frames remain unknown.
        start, end = params_node.start_byte, params_node.end_byte
        if (type(start) is not int or type(end) is not int
                or start < 0 or end < start or end - start > 64 * 1024):
            return None
        raw = params_node.text
        if (not isinstance(raw, bytes) or len(raw) != end - start
                or b"\\u" in raw):
            return None  # no Java Unicode-preprocessing/binding proof
        names: set[str] = set()
        for count, param in enumerate(params_node.named_children):
            if count >= 2000:
                return None
            if param.type in ("line_comment", "block_comment", "receiver_parameter"):
                continue
            if param.type not in (self._FORMAL_PARAM, self._SPREAD_PARAM):
                return None
            name = param.child_by_field_name("name")
            if name is None and param.type == self._SPREAD_PARAM:
                decl = self._first_child_of_type(param, (self._VAR_DECLARATOR,))
                name = decl.child_by_field_name("name") if decl is not None else None
            if name is None or name.type != self._IDENT:
                return None
            text = name.text.decode("utf-8", errors="replace")
            if not text or "\\" in text:
                return None  # raw Unicode preprocessing cannot prove absence
            names.add(text)
        if sum(len(frame) for frame in self._formal_bindings if frame is not None) + len(names) > 2000:
            return None
        return names

    def _formal_import_root_unproved(self, chain: list[str]) -> bool:
        if (len(chain) < 2 or chain[0] not in self.graph.imports
                or not self._formal_bindings):
            return False
        return any(frame is None or chain[0] in frame for frame in self._formal_bindings)

    def _type_parameter_kind_unknown(self, type_node, name: str) -> bool:
        """Deny a type-variable hint, without inferring its bound or value.

        Only actual enclosing type_parameters containers supply names. An
        incomplete/capped/raw-Unicode container cannot prove a reference-type
        name either. Qualified types and generic arguments are not rewritten.
        """
        current = type_node.parent
        for _ in range(64):
            if current is None:
                return False
            params = self._first_child_of_type(current, ("type_parameters",))
            if params is not None:
                start, end = params.start_byte, params.end_byte
                if (params.has_error or type(start) is not int or type(end) is not int
                        or start < 0 or end < start or end - start > 64 * 1024):
                    return True
                raw = params.text
                if (not isinstance(raw, bytes) or len(raw) != end - start
                        or b"\\u" in raw):
                    return True
                for count, parameter in enumerate(params.named_children):
                    if count >= 2000:
                        return True
                    if parameter.type in ("line_comment", "block_comment"):
                        continue
                    if parameter.type != "type_parameter":
                        return True
                    identifier = self._first_child_of_type(parameter, (self._TYPE_IDENT,))
                    if identifier is None:
                        return True
                    if identifier.text.decode("utf-8", errors="replace") == name:
                        return True
            current = current.parent
        return True  # A capped enclosing scope is unknown, never a named type.

    def _collect_param_types(self, params_node) -> dict[str, str | None]:
        """``name → declared type`` for a ``formal_parameters`` node."""
        out: dict[str, str | None] = {}
        if params_node is None:
            return out
        for p in params_node.children:
            if p.type not in (self._FORMAL_PARAM, self._SPREAD_PARAM):
                continue
            type_node = self._first_child_of_type(p, self._TYPE_NODES)
            name_node = self._first_child_of_type(p, (self._IDENT,))
            if name_node is None and p.type == self._SPREAD_PARAM:
                declarator = self._first_child_of_type(p, (self._VAR_DECLARATOR,))
                name_node = (declarator.child_by_field_name("name")
                             if declarator is not None else None)
            tn = self._type_name(type_node)
            if name_node is not None:
                # UNKNOWN still shadows an identically named outer field.
                out[name_node.text.decode("utf-8", errors="replace")] = tn
        return out

    def _collect_decl_types(self, decl_node) -> dict[str, str | None]:
        """``name → declared type`` for a ``field_declaration`` or
        ``local_variable_declaration`` (one type, ≥1 declarators)."""
        out: dict[str, str | None] = {}
        tn = self._type_name(
            self._first_child_of_type(decl_node, self._TYPE_NODES))
        for c in decl_node.children:
            if c.type != self._VAR_DECLARATOR:
                continue
            name_node = self._first_child_of_type(c, (self._IDENT,))
            if name_node is not None:
                out[name_node.text.decode("utf-8", errors="replace")] = tn
        return out

    def _resolve_receiver_type(self, chain: list[str]) -> str | None:
        """Declared type of a length-2 ``recv.m()`` receiver — a local /
        param (looked up first) or a field of the enclosing class. None
        when unresolvable (longer chain, ``this``/``super`` receiver,
        untyped local)."""
        if len(chain) != 2 or chain[0] in ("this", "super"):
            return None
        recv = chain[0]
        if recv in self._local_types:
            return self._local_types[recv]
        if self._field_types and recv in self._field_types[-1]:
            return self._field_types[-1][recv]
        return None

    # ------------------------------------------------------------------
    # Calls + indirection
    # ------------------------------------------------------------------

    def _visit_call(self, node: Node) -> None:
        """Every ``method_invocation``. Detect:

          * Plain ``foo()`` — chain ``["foo"]``.
          * ``Cls.staticMethod()`` — chain ``["Cls", "staticMethod"]``.
          * ``a.b.c()`` (field access chain) — chain
            ``["a", "b", "c"]``.
          * ``Class.forName("x.y.Z")`` →
            ``INDIRECTION_IMPORTLIB``.
          * ``<anything>.invoke(...)`` →
            ``INDIRECTION_REFLECT``.
        """
        chain = self._invocation_chain(node)
        if chain is None:
            _record_unresolved_call(self.graph, node, self._enclosing[-1] if self._enclosing else None, "complex_receiver")
            return

        # Reflective dispatch — Java's analog of Python's
        # importlib / getattr-by-name. We flag the file
        # whenever the standard reflective shapes appear:
        #   * Class.forName(...)
        #   * <method-or-class>.invoke(...) — covers the
        #     Method.invoke / Constructor.newInstance patterns.
        if chain == ["Class", "forName"]:
            self.graph.indirection.add(INDIRECTION_IMPORTLIB)
        elif (chain[-1:] == ["invoke"] and len(chain) >= 2) or (chain[-1:] == ["newInstance"] and len(chain) >= 2):
            self.graph.indirection.add(INDIRECTION_REFLECT)

        caller = self._enclosing[-1] if self._enclosing else None

        # Class-aware narrowing. Java implicit-receiver calls
        # (``foo()`` from inside a method) and ``this.foo()``
        # dispatch on the innermost non-nested enclosing class.
        # ``super.foo()`` is the parent — leave receiver_class
        # None and let the resolver search bases via the hierarchy.
        receiver_class: str | None = None
        if (self._class_stack and not self._class_stack[-1].nested
                and self._enclosing
                and (len(chain) == 1
                     or (len(chain) == 2 and chain[0] == "this"))):
            receiver_class = self._class_stack[-1].name

        # Typed dispatch (Tier 2): when the receiver is a simple
        # identifier with a declared type in scope (param/local/field),
        # record it so the resolver can bind to that type's hierarchy.
        receiver_type = (
            self._resolve_receiver_type(chain)
            if receiver_class is None else None
        )

        self.graph.calls.append(CallSite(
            line=node.start_point[0] + 1,
            chain=chain,
            caller=caller,
            receiver_class=receiver_class,
            receiver_type=receiver_type,
            receiver_unbound=self._formal_import_root_unproved(chain),
        ))

    def _invocation_chain(self, node) -> list[str] | None:
        """Convert a ``method_invocation`` node into the dotted
        chain.

        Shapes:
          * ``foo()`` — single ``identifier`` child + arg list.
          * ``Cls.method()`` — ``identifier`` + ``.`` +
            ``identifier`` + arg list.
          * ``a.b.c()`` — ``field_access`` (operand) + ``.`` +
            ``identifier`` (method name) + arg list.

        Returns None for non-name shapes (call results,
        casts, parenthesised expressions, etc.).
        """
        # The method_invocation's named children before
        # ``argument_list`` are some subset of:
        #   * receiver — identifier OR field_access (optional)
        #   * method name — identifier (always present)
        #   * type arguments — type_arguments (optional, ignored)
        #
        # The method name is always the LAST named identifier
        # before the argument_list; preceding names are the
        # receiver chain.
        named_before_args: list[Any] = []
        for child in node.children:
            if child.type == self._ARG_LIST:
                break
            if not child.is_named:
                continue
            if child.type in (self._IDENT, self._FIELD_ACCESS,
                              "this", "super"):
                named_before_args.append(child)
            elif child.type == "type_arguments":
                # Java generics on the call: ``foo.<T>bar()`` —
                # not relevant for chain extraction.
                continue
            else:
                # Unhandled operand shape (call result, cast,
                # parenthesised, etc.). Out of scope.
                return None

        if not named_before_args:
            return None
        method_ident = named_before_args[-1]
        if method_ident.type != self._IDENT:
            return None
        operand = (
            named_before_args[-2]
            if len(named_before_args) >= 2 else None
        )

        method_name = method_ident.text.decode()

        if operand is None:
            return [method_name]

        if operand.type == self._IDENT:
            return [operand.text.decode(), method_name]

        if operand.type in ("this", "super"):
            return [operand.type, method_name]

        if operand.type == self._FIELD_ACCESS:
            parts = self._field_access_chain(operand)
            if parts is None:
                return None
            return parts + [method_name]

        return None

    def _field_access_chain(self, node) -> list[str] | None:
        """``a.b.c`` (a ``field_access`` subtree) → ``["a", "b", "c"]``.

        A ``this``-rooted chain (``this.b.doIt()`` — the standard
        field-collaborator idiom) terminates in a ``this`` node, not a
        plain identifier; dropping it lost the whole CallSite and gave
        methods invoked only through fields a false NOT_CALLED."""
        # field_access children: object + . + field
        parts: list[str] = []
        cur = node
        while cur is not None and cur.type == self._FIELD_ACCESS:
            field = self._last_child_of_type(cur, (self._IDENT,))
            if field is None:
                return None
            parts.append(field.text.decode())
            # Operand is the first named child.
            operand = None
            for c in cur.children:
                if c.is_named:
                    operand = c
                    break
            cur = operand
        if cur is not None and cur.type == self._IDENT:
            parts.append(cur.text.decode())
            return list(reversed(parts))
        if cur is not None and cur.type in ("this", "super"):
            parts.append(cur.type)
            return list(reversed(parts))
        return None

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _first_child_of_type(node, types):
        for c in node.children:
            if c.type in types:
                return c
        return None

    @staticmethod
    def _last_child_of_type(node, types):
        last = None
        for c in node.children:
            if c.type in types:
                last = c
        return last


# ===========================================================================
# Rust
# ===========================================================================


def extract_call_graph_rust(
    content: str, *, _tree: Any = None,
) -> FileCallGraph:
    """Walk a Rust source string via tree-sitter-rust and return its
    :class:`FileCallGraph`.

    Returns an empty graph when ``tree_sitter_rust`` isn't installed
    or the file is unparseable.

    Rust shapes (import-map VALUES are dot-joined — the walker
    normalises ``::`` paths so OSV symbol matching stays uniform):

      * ``use foo::bar::Baz;`` -> ``imports["Baz"] = "foo.bar.Baz"``
      * ``use foo::bar as alias;`` -> ``imports["alias"] = "foo.bar"``
      * ``use foo::{Bar, Baz as B};`` -> binds both
      * ``use foo::*;`` -> ``INDIRECTION_WILDCARD_IMPORT``
      * ``Baz::new()`` (scoped path call) -> chain ``["Baz", "new"]``
      * ``a::b::c()`` -> chain ``["a", "b", "c"]``
      * ``inst.method()`` -> chain ``["inst", "method"]``
        (instance-method limitation as in Java/Go)

    Type-erased dispatch (``Any::downcast{,_ref,_mut}``, ``transmute``)
    hides the concrete target, so a file using it is flagged
    ``INDIRECTION_REFLECT``. Macro invocations carry
    ``INDIRECTION_MACRO_EXPANSION``: an unexpanded token tree cannot
    establish that a target has no callers.
    """
    tree = _ts_tree(content, "tree_sitter_rust", "Rust", _tree)
    if tree is None:
        return FileCallGraph(indirection={INDIRECTION_INCOMPLETE_PARSE})

    walker = _RustCallGraph()
    walker.walk(tree.root_node)
    if tree.root_node.has_error:
        walker.graph.indirection.add(INDIRECTION_INCOMPLETE_PARSE)
    return walker.graph


class _RustCallGraph:
    """Single-pass tree-sitter-rust walk."""

    _USE_DECL = "use_declaration"
    _SCOPED_IDENT = "scoped_identifier"
    _SCOPED_USE_LIST = "scoped_use_list"
    _USE_LIST = "use_list"
    _USE_AS_CLAUSE = "use_as_clause"
    _USE_WILDCARD = "use_wildcard"
    _IDENT = "identifier"
    _FIELD_IDENT = "field_identifier"
    _FUNCTION_ITEM = "function_item"
    _FUNCTION_SIG = "function_signature_item"
    _CALL_EXPR = "call_expression"
    _FIELD_EXPR = "field_expression"
    _ARGS = "arguments"
    _TYPE_IDENT = "type_identifier"
    _STRUCT_ITEM = "struct_item"
    _ENUM_ITEM = "enum_item"
    _UNION_ITEM = "union_item"
    _TRAIT_ITEM = "trait_item"
    _IMPL_ITEM = "impl_item"
    _MOD_ITEM = "mod_item"
    _DECL_LIST = "declaration_list"
    _SELF = "self"
    # Type-erased dispatch primitives — calls whose concrete target is hidden
    # at runtime; their presence masks the file's functions to UNCERTAIN.
    _REFLECT_TAILS = frozenset({
        "downcast", "downcast_ref", "downcast_mut", "transmute",
    })

    def __init__(self) -> None:
        self.graph = FileCallGraph()
        self._enclosing: list[str] = []
        # Class context for ``impl Foo { fn m() {} }`` — methods
        # in the impl block belong to ``Foo``. ``impl Trait for
        # Foo`` also belongs to ``Foo`` (the second type_identifier).
        # Same convention as Python / Java class_stack.
        self._class_stack: list[ClassDef] = []
        # Module nesting for mod_item; not threaded into
        # package_name (Rust file modules are path-derived) but
        # used to mark nested classes.
        self._mod_depth: int = 0

    def walk(self, node) -> None:
        _drive_visit(self, node)

    def _visit(self, node: Node):
        if node.type == "macro_invocation":
            self.graph.indirection.add(INDIRECTION_MACRO_EXPANSION)
        if node.type in ("attribute_item", "inner_attribute_item"):
            attribute = next((c for c in node.named_children if c.type == "attribute"), None)
            name = attribute.child_by_field_name("name") if attribute is not None else None
            if name is None and attribute is not None:
                name = next((c for c in attribute.named_children if c.type in (
                    "identifier", "scoped_identifier")), None)
            # Small, closed seed of non-expanding built-in attributes. Unknown
            # attributes can be procedural macros or alter external linkage.
            inert = {b"repr", b"allow", b"warn", b"deny", b"forbid", b"inline", b"cold",
                     b"must_use", b"non_exhaustive"}
            if name is None or name.text not in inert:
                self.graph.indirection.add(INDIRECTION_MACRO_EXPANSION)
        if node.type == self._FUNCTION_ITEM:
            name = self._first_child_of_type(node, (self._IDENT,))
            method_name = name.text.decode() if name else "<anon>"
            # Register the method on the directly-enclosing impl
            # block (the innermost class on the stack). Skip if
            # we're inside a nested function (functions can be
            # nested inside other functions in Rust — those aren't
            # methods of the outer class).
            if self._class_stack and not self._enclosing:
                self._class_stack[-1].methods.append(
                    (method_name, node.start_point[0] + 1),
                )
            self._enclosing.append(method_name)
            try:
                for c in node.children:
                    yield c
            finally:
                self._enclosing.pop()
            return

        if node.type == self._FUNCTION_SIG:
            # ``fn name(args);`` inside a trait body — no body, no
            # calls to walk, but does count as a method definition
            # on the trait.
            name = self._first_child_of_type(node, (self._IDENT,))
            if name is not None and self._class_stack:
                method_name = name.text.decode()
                self._class_stack[-1].methods.append(
                    (method_name, node.start_point[0] + 1),
                )
            return

        if node.type == self._USE_DECL:
            self._handle_use(node)
            return

        if node.type == self._MOD_ITEM:
            self._mod_depth += 1
            try:
                for c in node.children:
                    yield c
            finally:
                self._mod_depth -= 1
            return

        if node.type in (self._STRUCT_ITEM, self._ENUM_ITEM,
                         self._UNION_ITEM, self._TRAIT_ITEM):
            # ``struct Foo;`` / ``enum E { ... }`` / ``trait T``
            # declares the class itself. Bases are the trait
            # supertraits for trait_item (``trait T: A + B``); for
            # struct/enum/union there are no bases (impls add them).
            name_node = self._first_child_of_type(node, (
                self._TYPE_IDENT,
            ))
            bases: list[str] = []
            if node.type == self._TRAIT_ITEM:
                # Trait supertraits live inside a ``trait_bounds``
                # node — collect type_identifiers there.
                bounds = self._first_child_of_type(node, (
                    "trait_bounds",
                ))
                if bounds is not None:
                    bases.extend(sub.text.decode() for sub in bounds.children if sub.type == self._TYPE_IDENT)
            if name_node is not None:
                cdef = ClassDef(
                    name=name_node.text.decode(),
                    line=node.start_point[0] + 1,
                    bases=bases,
                    nested=(
                        bool(self._class_stack)
                        or bool(self._enclosing)
                        or self._mod_depth > 0
                    ),
                )
                self.graph.classes.append(cdef)
                # Trait bodies hold method signatures we want
                # registered; struct/enum bodies don't define
                # methods (those live in separate impl blocks).
                self._class_stack.append(cdef)
                try:
                    for c in node.children:
                        yield c
                finally:
                    self._class_stack.pop()
                return
            # Anon — recurse without push.
            for c in node.children:
                yield c
            return

        if node.type == self._IMPL_ITEM:
            # ``impl Foo`` or ``impl Trait for Foo``. Method
            # definitions inside belong to ``Foo``. The grammar
            # emits two type_identifier children for the second
            # shape; the impl target is the LAST one. Generic
            # impls (``impl<T> Box<T>``) wrap the target in a
            # ``generic_type`` node whose first child is the
            # type_identifier we want.
            target_names: list[str] = []
            for c in node.children:
                if c.type == self._TYPE_IDENT:
                    target_names.append(c.text.decode())  # type: ignore[union-attr]
                elif c.type == "generic_type":
                    ti = self._first_child_of_type(c, (self._TYPE_IDENT,))
                    if ti is not None:
                        target_names.append(ti.text.decode())
                elif c.type == self._SCOPED_IDENT:
                    parts = self._scoped_parts(c)
                    if parts:
                        target_names.append(parts[-1])
            if not target_names:
                # Unsupported shape — skip class binding, still
                # recurse so calls inside are still captured.
                for c in node.children:
                    yield c
                return
            target = target_names[-1]
            # ``impl Trait for Foo`` (a ``for`` keyword + >=2 type names) is a
            # TRAIT impl — record the trait as a base of the target so its
            # methods become virtual-dispatch candidates (a trait method is
            # reachable via ``&dyn Trait`` / a generic bound even with no
            # resolved caller). ``impl Foo`` (inherent) records no base.
            trait_base = (
                target_names[0]
                if (len(target_names) >= 2
                    and any(c.type == "for" for c in node.children))
                else None
            )
            # Try to bind to the already-recorded ClassDef
            # (same-file struct/enum) so methods accumulate on a
            # single ClassDef rather than per-impl. If the impl
            # target wasn't declared in this file, synthesise an
            # impl-only ClassDef so cross-file method matching
            # still works.
            target_cls = next(
                (c for c in self.graph.classes if c.name == target),
                None,
            )
            if target_cls is None:
                target_cls = ClassDef(
                    name=target,
                    line=node.start_point[0] + 1,
                    bases=[trait_base] if trait_base else [],
                    nested=self._mod_depth > 0,
                )
                self.graph.classes.append(target_cls)
            elif trait_base and trait_base not in target_cls.bases:
                # Accumulate trait bases across multiple impl blocks.
                target_cls.bases.append(trait_base)
            self._class_stack.append(target_cls)
            try:
                for c in node.children:
                    yield c
            finally:
                self._class_stack.pop()
            return

        if node.type == self._CALL_EXPR:
            chain = self._call_chain(node)
            if chain:
                line = node.start_point[0] + 1
                caller = self._enclosing[-1] if self._enclosing else None
                # Class-aware: ``self.foo()`` inside a method
                # dispatches on the enclosing impl target. The
                # chain shape is ``["self", "foo"]``.
                receiver_class: str | None = None
                if (self._class_stack and self._enclosing
                        and len(chain) == 2 and chain[0] == "self"):
                    receiver_class = self._class_stack[-1].name
                self.graph.calls.append(
                    CallSite(
                        line=line, chain=chain, caller=caller,
                        receiver_class=receiver_class,
                    )
                )
            # Type-erased dispatch hides which concrete function runs:
            # ``Any::downcast{,_ref,_mut}`` (runtime downcast then call) and
            # ``transmute`` (can fabricate fn pointers). Flag the file →
            # its functions hedge to UNCERTAIN rather than NOT_CALLED (FN-safe).
            # Checked off the call NODE (not the chain) so the common turbofish
            # form ``downcast_ref::<T>()`` — whose ``generic_function`` callee
            # emits no chain edge — is still caught. (Macros are NOT flagged:
            # ubiquitous in Rust; blanket-masking would gut the signal — a
            # documented limitation.)
            if self._callee_tail(node) in self._REFLECT_TAILS:
                self.graph.indirection.add(INDIRECTION_REFLECT)
            for c in node.children:
                yield c
            return

        for c in node.children:
            yield c

    # --- use ---

    def _handle_use(self, node) -> None:
        for c in node.children:
            if c.type == self._USE_WILDCARD:
                self.graph.indirection.add(INDIRECTION_WILDCARD_IMPORT)
            elif c.type == self._SCOPED_IDENT:
                parts = self._scoped_parts(c)
                if parts:
                    bound = parts[-1]
                    # Use ``.`` separator (matches the cross-language
                    # resolver's qualified-name convention) even
                    # though Rust source uses ``::``. Keeps OSV
                    # symbol matching uniform across ecosystems.
                    self.graph.imports[bound] = self._import_path(parts, source_path=c)
            elif c.type in (self._SCOPED_USE_LIST, self._USE_LIST):
                self._handle_scoped_use_list(c)
            elif c.type == self._USE_AS_CLAUSE:
                # Top-level ``use foo::bar::Baz as Q;`` — no prefix.
                self._handle_use_as(c, prefix=())
            elif c.type == "use_wildcard":
                self.graph.indirection.add(INDIRECTION_WILDCARD_IMPORT)
            elif c.type == self._IDENT:
                # ``use foo;`` (rare standalone)
                name = c.text.decode()
                self.graph.imports[name] = self._import_path((name,))

    def _handle_scoped_use_list(self, node) -> None:
        # Complete use groups are walked iteratively. Prefixes belong to each
        # stack entry, so sibling subgroups cannot borrow each other's path.
        def path_parts(path_node):
            pending = [path_node]
            while pending:
                part = pending.pop()
                if part.type in ("line_comment", "block_comment"):
                    continue  # Rust grammar extras do not change path identity.
                if part.type not in (self._IDENT, self._SCOPED_IDENT):
                    return None  # self/crate/super need module context we lack.
                children = [child for child in part.children if child.is_named
                            and child.type not in ("line_comment", "block_comment")]
                if part.type == self._SCOPED_IDENT and len(children) != 2:
                    # The legacy helper assumes path+name. Unary leading-::
                    # nodes lack that proof and would duplicate their name.
                    return None
                pending.extend(children)
            return self._scoped_parts(path_node)

        pending = [(node, ())]
        while pending:
            current, inherited = pending.pop()
            if current.type == self._SCOPED_USE_LIST:
                prefix = list(inherited) if inherited is not None else None
                list_node = None
                for child in current.children:
                    if child.type == self._USE_LIST:
                        list_node = child
                    elif child.type == self._IDENT:
                        if prefix is not None:
                            prefix.append(child.text.decode())
                    elif child.type == self._SCOPED_IDENT:
                        parts = path_parts(child)
                        if parts and prefix is not None:
                            prefix.extend(parts)
                        else:
                            prefix = None
                    elif child.is_named and child.type not in ("line_comment", "block_comment"):
                        prefix = None
                if list_node is not None:
                    pending.append((list_node, tuple(prefix) if prefix is not None else None))
                continue
            if current.type == self._USE_LIST:
                pending.extend((child, inherited) for child in reversed(current.children))
                continue
            if current.type == self._USE_WILDCARD:
                # This is real wildcard syntax even if its module prefix
                # cannot be resolved; never fabricate the flag for a cap.
                self.graph.indirection.add(INDIRECTION_WILDCARD_IMPORT)
            elif inherited is None:
                continue
            elif current.type == self._IDENT:
                name = current.text.decode()
                self.graph.imports[name] = self._import_path((*inherited, name))
            elif current.type == self._USE_AS_CLAUSE:
                original = next((part for part in current.children if part.is_named), None)
                if (original is not None and
                        (original.type == self._IDENT or
                         (original.type == self._SCOPED_IDENT and path_parts(original)))):
                    self._handle_use_as(current, prefix=inherited)
            elif current.type == self._SCOPED_IDENT:
                parts = path_parts(current)
                if parts:
                    self.graph.imports[parts[-1]] = self._import_path((*inherited, *parts))

    def _handle_use_as(self, node, *, prefix=()) -> None:
        """``Original as Alias`` (use_as_clause). The original
        side may be a bare identifier (inside a use_list) or a
        scoped_identifier (top-level ``use foo::bar::Baz as Q;``)."""
        original_parts: list[str] = []
        original_node = None
        alias: str | None = None
        idents_seen = 0
        for c in node.children:
            if c.type == self._SCOPED_IDENT:
                original_parts = self._scoped_parts(c)
                original_node = c
            elif c.type == self._IDENT:
                if not original_parts and idents_seen == 0:
                    original_parts = [c.text.decode()]
                    idents_seen += 1
                else:
                    alias = c.text.decode()
        if not original_parts or alias is None:
            return
        full = self._import_path((*prefix, *original_parts), source_path=original_node)
        self.graph.imports[alias] = full

    @staticmethod
    def _import_path(parts, *, source_path=None) -> str:
        # Typed Rust identifier nodes retain raw spelling (r#type), but the
        # referenced export's semantic name is type. Keep local binding keys,
        # call chains and definition/caller spellings unchanged: consumers join
        # those raw source names before reading this qualified target value.
        # No Unicode normalization, module-root inference or signature rewrite.
        if source_path is not None:
            pending = [source_path]
            while pending:
                current = pending.pop()
                if current.type == "identifier":
                    continue
                if current.type != "scoped_identifier":
                    return ".".join(parts)
                children = [child for child in current.children if child.is_named
                            and child.type not in ("line_comment", "block_comment")]
                if len(children) != 2:
                    return ".".join(parts)
                pending.extend(children)
        return ".".join(part[2:] if part.startswith("r#") else part for part in parts)

    def _scoped_parts(self, node) -> list[str]:
        """``foo::bar::Baz`` -> ``["foo", "bar", "Baz"]``."""
        out: list[str] = []
        # Recursive: scoped_identifier nests with deeper scope_identifier
        # on the left.
        cur = node
        stack: list[list[str]] = []
        # Walk down the LHS scoped_identifier chain.
        while cur is not None and cur.type == self._SCOPED_IDENT:
            named = [c for c in cur.children if c.is_named]
            if not named:
                return []
            # Last named is the trailing identifier; first is the
            # remaining LHS (recurse).
            trailing = named[-1]
            if trailing.type != self._IDENT:
                return []
            stack.append([trailing.text.decode()])
            cur = named[0] if named[0].type == self._SCOPED_IDENT else None
            if named[0].type == self._IDENT:
                out.append(named[0].text.decode())
                break
        # Append the popped trailing names in left-to-right order.
        for s in reversed(stack):
            out.extend(s)
        return out

    # --- calls ---

    def _call_chain(self, node) -> list[str] | None:
        """First named child is the callee. ``arguments`` follows."""
        callee = None
        for c in node.children:
            if c.type == self._ARGS:
                break
            if c.is_named:
                callee = c
                break
        if callee is None:
            return None
        if callee.type == "generic_function":
            # Type arguments instantiate the same named function. Only plain
            # identifier paths establish that reference; fields/qualified types
            # and unary absolute paths retain their existing unknown status.
            functions = [child for child in callee.children if child.is_named
                         and child.type not in ("type_arguments", "line_comment", "block_comment")]
            if len(functions) != 1:
                return None
            callee = functions[0]
            pending = [callee]
            while pending:
                part = pending.pop()
                if part.type == self._IDENT:
                    continue
                if part.type != self._SCOPED_IDENT:
                    return None
                children = [child for child in part.children if child.is_named
                            and child.type not in ("line_comment", "block_comment")]
                if len(children) != 2:
                    return None
                pending.extend(children)
        if callee.type == self._IDENT:
            return [callee.text.decode()]
        if callee.type == self._SCOPED_IDENT:
            return self._scoped_parts(callee) or None
        if callee.type == self._FIELD_EXPR:
            return self._field_chain(callee)
        return None

    def _callee_tail(self, node) -> str | None:
        """Trailing method/function name of a call, unwrapping a turbofish
        ``generic_function`` (``x.downcast_ref::<T>()`` → ``downcast_ref``,
        ``mem::transmute::<A,B>(x)`` → ``transmute``) — used for the reflect
        masking flag, which must fire even when the generic callee emits no
        normal chain edge."""
        callee = None
        for c in node.children:
            if c.type == self._ARGS:
                break
            if c.is_named:
                callee = c
                break
        if callee is None:
            return None
        if callee.type == "generic_function":
            inner = next((c for c in callee.children
                          if c.is_named and c.type != "type_arguments"), None)
            callee = inner if inner is not None else callee
        if callee.type == self._FIELD_EXPR:
            fid = None
            for c in callee.children:
                if c.type == self._FIELD_IDENT:
                    fid = c
            return fid.text.decode() if fid is not None else None
        if callee.type == self._SCOPED_IDENT:
            parts = self._scoped_parts(callee)
            return parts[-1] if parts else None
        if callee.type == self._IDENT:
            return callee.text.decode()
        return None

    def _field_chain(self, node) -> list[str] | None:
        """``a.b.c`` (field_expression) -> ``["a", "b", "c"]``."""
        parts: list[str] = []
        cur = node
        while cur is not None and cur.type == self._FIELD_EXPR:
            field = None
            for c in cur.children:
                if c.type == self._FIELD_IDENT:
                    field = c
            if field is None:
                return None
            parts.append(field.text.decode())
            operand = None
            for c in cur.children:
                if c.is_named:
                    operand = c
                    break
            cur = operand
        if cur is None:
            return None
        if cur.type == self._IDENT:
            parts.append(cur.text.decode())
            return list(reversed(parts))
        if cur.type == self._SELF:
            parts.append("self")
            return list(reversed(parts))
        if cur.type == self._SCOPED_IDENT:
            scoped = self._scoped_parts(cur)
            if not scoped:
                return None
            return scoped + list(reversed(parts))
        return None

    @staticmethod
    def _first_child_of_type(node, types):
        for c in node.children:
            if c.type in types:
                return c
        return None


# ===========================================================================
# Ruby
# ===========================================================================


def extract_call_graph_ruby(
    content: str, *, _tree: Any = None,
) -> FileCallGraph:
    """Walk a Ruby source string via tree-sitter-ruby and return its
    :class:`FileCallGraph`.

    Returns an empty graph when ``tree_sitter_ruby`` isn't installed
    or the file is unparseable.

    Ruby shapes:

      * ``require "json"`` / ``require_relative "x/y"`` -> imports
      * ``Foo.bar`` (constant + method) -> chain ``["Foo", "bar"]``
      * ``foo`` (bare) -> chain ``["foo"]``
      * ``a.b.c`` -> chain ``["a", "b", "c"]``
      * ``send / public_send / __send__`` -> ``INDIRECTION_REFLECT``
      * ``Object.const_get("X")`` /
        ``Kernel.const_get("X")`` -> ``INDIRECTION_IMPORTLIB``
      * ``eval(...)`` / ``instance_eval`` / ``class_eval`` ->
        ``INDIRECTION_EVAL``

    Limitation: Ruby's metaprogramming is heavy. We catch the
    common reflection vectors but ``define_method`` /
    ``method_missing`` / etc. produce calls invisible to static
    analysis — same family of limitation as Python ``getattr``.
    """
    tree = _ts_tree(content, "tree_sitter_ruby", "Ruby", _tree)
    if tree is None:
        return FileCallGraph(indirection={INDIRECTION_INCOMPLETE_PARSE})

    walker = _RubyCallGraph()
    walker.walk(tree.root_node)
    if tree.root_node.has_error:
        walker.graph.indirection.add(INDIRECTION_INCOMPLETE_PARSE)
    return _attach_symbol_scopes(walker.graph, content, "ruby", tree)


class _RubyCallGraph:
    """Single-pass tree-sitter-ruby walk."""

    _CALL = "call"
    _METHOD = "method"
    _SINGLETON_METHOD = "singleton_method"
    _IDENT = "identifier"
    _CONSTANT = "constant"
    _SCOPE_RES = "scope_resolution"
    _STRING = "string"
    _STRING_CONTENT = "string_content"
    _ARG_LIST = "argument_list"
    _CLASS_NODE = "class"
    _MODULE_NODE = "module"
    _SUPERCLASS = "superclass"
    _SELF = "self"
    # Sigiled variable receivers (``@ivar.m()`` / ``@@cvar.m()`` /
    # ``$gvar.m()``). Not consuming these as receivers made the METHOD
    # identifier read as the receiver, so ``@service.fetch()`` emitted
    # a bare ``["fetch"]`` chain — a false DEFINITIVE internal edge to
    # any same-file ``def fetch``. The sigiled text is kept as the
    # chain head so it can never collide with a real constant/module.
    _VAR_RECEIVER_NODES = (
        "instance_variable", "class_variable", "global_variable",
    )

    _REFLECT_NAMES: ClassVar[set[str]] = {"send", "public_send", "__send__"}
    _CONST_GET_NAMES: ClassVar[set[str]] = {"const_get"}
    _EVAL_NAMES: ClassVar[set[str]] = {"eval", "instance_eval", "class_eval", "module_eval"}
    _REQUIRE_NAMES: ClassVar[set[str]] = {"require", "require_relative", "load"}

    def __init__(self) -> None:
        self.graph = FileCallGraph()
        self._enclosing: list[str] = []
        # Class context. Ruby ``self.foo()`` dispatches on the
        # innermost ``class`` (modules dispatch to module functions
        # but those aren't instance-bound, so we don't tag
        # receiver_class for modules).
        self._class_stack: list[ClassDef] = []
        # Module nesting stack — used to build ``package_name``
        # for nested modules. Ruby's top-level file is its own
        # module; nested ``module Foo; module Bar; ...`` produce
        # ``package_name="Foo.Bar"``.
        self._mod_stack: list[str] = []

    def walk(self, node) -> None:
        _drive_visit(self, node)

    def _visit(self, node: Node):
        if node.type == self._MODULE_NODE:
            name_node = self._first_child_of_type(node, (
                self._CONSTANT,
            ))
            if name_node is not None:
                mod_name = name_node.text.decode()
                self._mod_stack.append(mod_name)
                # Set graph.package_name to the dotted form of the
                # current module nesting. Last setter wins per
                # file — typical Ruby files declare one or two
                # module nesting levels at file top, so the deepest
                # nesting is the canonical package.
                self.graph.package_name = ".".join(self._mod_stack)
                try:
                    for c in node.children:
                        yield c
                finally:
                    self._mod_stack.pop()
                return
            for c in node.children:
                yield c
            return

        if node.type == self._CLASS_NODE:
            name_node = self._first_child_of_type(node, (
                self._CONSTANT,
            ))
            if name_node is not None:
                bases: list[str] = []
                # Ruby is single-inheritance — ``superclass`` carries
                # exactly one base.
                supercls = self._first_child_of_type(node, (
                    self._SUPERCLASS,
                ))
                if supercls is not None:
                    base_node = self._first_child_of_type(supercls, (
                        self._CONSTANT, self._SCOPE_RES,
                    ))
                    if base_node is not None:
                        if base_node.type == self._SCOPE_RES:
                            bases = [".".join(
                                self._chain_from_node(base_node)
                            )]
                        else:
                            bases = [base_node.text.decode()]
                cdef = ClassDef(
                    name=name_node.text.decode(),
                    line=node.start_point[0] + 1,
                    bases=bases,
                    nested=bool(self._class_stack) or bool(self._enclosing),
                )
                self.graph.classes.append(cdef)
                self._class_stack.append(cdef)
                try:
                    for c in node.children:
                        yield c
                finally:
                    self._class_stack.pop()
                return
            for c in node.children:
                yield c
            return

        if node.type in (self._METHOD, self._SINGLETON_METHOD):
            # ``def helper`` (method) and ``def self.helper`` /
            # ``def Cls.helper`` (singleton_method) share the same
            # method-name shape — the first ``identifier`` after the
            # ``def`` keyword. Singleton methods inside a module
            # body are the typical ``self.x`` module function form.
            if node.type == self._SINGLETON_METHOD:
                # The receiver may itself be an identifier; it is not the name.
                name = node.child_by_field_name("name")
                if (name is not None and (name.type != self._IDENT
                        or name.has_error or name.is_missing)):
                    name = None
            else:
                name = self._first_child_of_type(node, (self._IDENT,))
            method_name = name.text.decode() if name else "<anon>"
            if self._class_stack and not self._enclosing:
                self._class_stack[-1].methods.append(
                    (method_name, node.start_point[0] + 1),
                )
            self._enclosing.append(method_name)
            try:
                for c in node.children:
                    yield c
            finally:
                self._enclosing.pop()
            return

        if node.type == "identifier" and node.parent and node.parent.type not in (
            self._CALL, self._METHOD,
        ):
            # bare-identifier "call" — Ruby allows ``foo`` without
            # parens to call ``foo()``. Tree-sitter wraps this as
            # an identifier in some contexts; for static analysis
            # we focus on explicit ``call`` nodes (see below) to
            # avoid over-reporting.
            pass

        if node.type == self._CALL:
            self._handle_call(node)
            for c in node.children:
                yield c
            return

        for c in node.children:
            yield c

    def _explicit_call_receiver(self, node):
        """Actual receiver/name children around an explicit call operator.

        Unsupported expression receivers supply no representable chain; they
        must not turn the following method identifier into a bare callee.
        No type inference or synthetic receiver name is introduced.
        """
        receiver = None
        operator_seen = False
        for child in node.children:
            if child.type == self._ARG_LIST:
                break
            if (child.type in (".", "&.", "::")
                    or (child.end_byte - child.start_byte <= 2
                        and child.text in (b".", b"&.", b"::"))):
                operator_seen = True
                continue
            if not child.is_named or child.type == "comment":
                continue
            if operator_seen:
                return receiver, child
            receiver = child
        return (receiver, None) if operator_seen else (None, None)

    def _handle_call(self, node) -> None:
        explicit, explicit_method = self._explicit_call_receiver(node)
        explicit_chain = self._chain_from_node(explicit) if explicit is not None else []
        if explicit is not None and (
                explicit_method is None
                or explicit_method.type not in (self._IDENT, self._CONSTANT)
                or not explicit_chain):
            # Keep potential metaprogramming evidence even when the ordinary
            # call receiver cannot be represented. Never invent a bare require.
            method_name = explicit_method.text.decode() if explicit_method is not None else ""
            if method_name in self._REFLECT_NAMES:
                self.graph.indirection.add(INDIRECTION_REFLECT)
            if method_name in self._CONST_GET_NAMES:
                self.graph.indirection.add(INDIRECTION_IMPORTLIB)
            if method_name in self._EVAL_NAMES:
                self.graph.indirection.add(INDIRECTION_EVAL)
            return
        # ``call`` shape: receiver + . + method + arguments
        receiver = None
        method = None
        for c in node.children:
            if c.type == self._ARG_LIST:
                break
            if c.is_named:
                if method is None and c.type in (
                    self._IDENT, self._CONSTANT,
                ):
                    if receiver is None:
                        # First named child — could be the method
                        # (no receiver) or the receiver of a chain.
                        receiver = c
                    else:
                        method = c
                elif c.type == self._SELF and receiver is None:
                    # ``self.foo`` — keep ``self`` as the receiver
                    # so the chain reads ``["self", "foo"]``.
                    receiver = c
                elif (c.type in self._VAR_RECEIVER_NODES
                        and receiver is None):
                    # ``@service.fetch`` — the ivar is the receiver;
                    # without this the method name landed in the
                    # receiver slot (see _VAR_RECEIVER_NODES).
                    receiver = c
                elif c.type in (self._SCOPE_RES, self._CALL):
                    receiver = c
                else:
                    continue
        # Bare-call branch: ``foo()`` or ``require "x"`` parses as
        # a call with only a receiver (the function name itself)
        # and an arg_list, no separate ``method`` child.
        if method is None and receiver is not None:
            chain = self._chain_from_node(receiver)
            if chain:
                self._record(node, chain)
                bare = chain[0]
                if bare in self._REQUIRE_NAMES:
                    self._extract_require_arg(node)
                if bare in self._EVAL_NAMES:
                    self.graph.indirection.add(INDIRECTION_EVAL)
                if bare in self._REFLECT_NAMES:
                    self.graph.indirection.add(INDIRECTION_REFLECT)
                if bare in self._CONST_GET_NAMES:
                    self.graph.indirection.add(INDIRECTION_IMPORTLIB)
            return

        # Method-found branch: ``Foo.bar(...)`` / ``inst.method(...)``.
        if method is None:
            return
        receiver_chain = (explicit_chain if explicit is not None else
                          self._chain_from_node(receiver) if receiver else [])
        method_name = method.text.decode()
        chain = receiver_chain + [method_name]
        if receiver is None or receiver_chain:
            self._record(node, chain)
        # A nested unsupported receiver must not collapse to a bare method;
        # the indirection flags below still describe its actual call spelling.
        if method_name in self._REFLECT_NAMES:
            self.graph.indirection.add(INDIRECTION_REFLECT)
        if method_name in self._CONST_GET_NAMES:
            self.graph.indirection.add(INDIRECTION_IMPORTLIB)
        if method_name in self._EVAL_NAMES:
            self.graph.indirection.add(INDIRECTION_EVAL)

    def _extract_require_arg(self, node) -> None:
        """For a ``require "x"`` call node, register the string arg
        as an import binding."""
        args = self._first_child_of_type(node, (self._ARG_LIST,))
        if args is None:
            return
        for a in args.children:
            if a.type == self._STRING:
                for sc in a.children:
                    if sc.type == self._STRING_CONTENT:
                        path = sc.text.decode()
                        bound = path.split("/")[-1]
                        self.graph.imports[bound] = path

    def _chain_from_node(self, node) -> list[str]:
        if node is None:
            return []
        if node.type in (self._IDENT, self._CONSTANT):
            return [node.text.decode()]
        if node.type == self._SELF:
            return ["self"]
        if node.type in self._VAR_RECEIVER_NODES:
            # Sigiled text (``@service``) — unresolvable receiver, but
            # the tail method still feeds method-match evidence.
            return [node.text.decode()]
        if node.type == self._SCOPE_RES:
            parts: list[str] = []
            for c in node.children:
                if c.type in (self._IDENT, self._CONSTANT):
                    parts.append(c.text.decode())
                elif c.type == self._SCOPE_RES:
                    parts = self._chain_from_node(c) + parts
            return parts
        if node.type == self._CALL:
            # nested chain a.b.c
            return self._chain_from_call(node)
        return []

    def _chain_from_call(self, node) -> list[str]:
        explicit, method_node = self._explicit_call_receiver(node)
        if explicit is not None:
            if method_node is None or method_node.type not in (self._IDENT, self._CONSTANT):
                return []
            receiver_chain = self._chain_from_node(explicit)
            if not receiver_chain:
                return []
            # Reuse the one recursively computed receiver chain. Rewalking it
            # in the legacy tail would double work at every nested call.
            return receiver_chain + [method_node.text.decode()]
        receiver = None
        method = None
        for c in node.children:
            if c.type == self._ARG_LIST:
                break
            if c.is_named:
                if receiver is None and c.type in (
                    self._IDENT, self._CONSTANT, self._SCOPE_RES, self._CALL,
                    # ``self`` / sigiled-variable heads of nested
                    # chains (``self.service.fetch`` lost its ``self``
                    # head without these).
                    self._SELF, *self._VAR_RECEIVER_NODES,
                ):
                    receiver = c
                elif method is None and c.type in (
                    self._IDENT, self._CONSTANT,
                ):
                    method = c
        if receiver is None:
            return []
        rc = self._chain_from_node(receiver)
        if method is None:
            return rc
        return rc + [method.text.decode()]

    def _record(self, node: Node, chain: list[str]) -> None:
        line = node.start_point[0] + 1
        caller = self._enclosing[-1] if self._enclosing else None
        # ``self.foo()`` inside an instance method → narrow to the
        # enclosing class. Bare-name ``foo()`` resolves through
        # Ruby's method-lookup chain (could be from a mixin, the
        # superclass, or the same class); without runtime semantics
        # we can't narrow it, so leave receiver_class None.
        # Exactly length 2: in ``self.service.fetch`` the method
        # belongs to the field's class, not the enclosing one.
        receiver_class: str | None = None
        if (self._class_stack and not self._class_stack[-1].nested
                and self._enclosing
                and len(chain) == 2 and chain[0] == "self"):
            receiver_class = self._class_stack[-1].name
        self.graph.calls.append(
            CallSite(
                line=line, chain=chain, caller=caller, start_byte=node.start_byte, end_byte=node.end_byte,
                receiver_class=receiver_class,
            )
        )

    @staticmethod
    def _first_child_of_type(node, types):
        for c in node.children:
            if c.type in types:
                return c
        return None


# ===========================================================================
# C# (NuGet)
# ===========================================================================


def extract_call_graph_csharp(
    content: str, *, _tree: Any = None,
) -> FileCallGraph:
    """Walk a C# source string via tree-sitter-c-sharp and return
    its :class:`FileCallGraph`.

    Returns an empty graph when ``tree_sitter_c_sharp`` isn't
    installed or the file is unparseable.

    C# shapes:

      * ``using System.Text;`` -> ``imports["Text"] = "System.Text"``
      * ``using static System.Math;`` -> static-class import
      * ``using JsonNet = Newtonsoft.Json.Linq;`` -> alias import
      * ``Foo.Bar()`` (static class) -> chain ``["Foo", "Bar"]``
      * ``inst.Method()`` -> chain ``["inst", "Method"]``
      * ``Type.GetMethod("X")`` /
        ``Activator.CreateInstance(...)`` -> ``INDIRECTION_REFLECT``
      * ``Assembly.Load(...)`` -> ``INDIRECTION_IMPORTLIB``
    """
    tree = _ts_tree(content, "tree_sitter_c_sharp", "C#", _tree)
    if tree is None:
        return FileCallGraph(indirection={INDIRECTION_INCOMPLETE_PARSE})

    walker = _CSharpCallGraph()
    walker.walk(tree.root_node)
    if tree.root_node.has_error:
        walker.graph.indirection.add(INDIRECTION_INCOMPLETE_PARSE)
    return _attach_symbol_scopes(walker.graph, content, "csharp", tree)


class _CSharpCallGraph:
    """Single-pass tree-sitter-c-sharp walk."""

    _USING = "using_directive"
    _QUALIFIED = "qualified_name"
    _IDENT = "identifier"
    _METHOD_DECL = "method_declaration"
    _CONSTRUCTOR_DECL = "constructor_declaration"
    _INVOCATION = "invocation_expression"
    _MEMBER_ACCESS = "member_access_expression"
    _ARG_LIST = "argument_list"
    _NAMESPACE_DECL = "namespace_declaration"
    _FILE_NAMESPACE_DECL = "file_scoped_namespace_declaration"
    _CLASS_DECL = "class_declaration"
    _INTERFACE_DECL = "interface_declaration"
    _STRUCT_DECL = "struct_declaration"
    _RECORD_DECL = "record_declaration"
    _BASE_LIST = "base_list"
    _THIS = "this_expression"
    _PARAMETER_LIST = "parameter_list"
    _PARAMETER = "parameter"
    _FIELD_DECL = "field_declaration"
    _LOCAL_DECL_STMT = "local_declaration_statement"
    _VAR_DECLARATION = "variable_declaration"
    _VAR_DECLARATOR = "variable_declarator"
    _DECLARATION_LIST = "declaration_list"
    _GENERIC_NAME = "generic_name"
    _NULLABLE_TYPE = "nullable_type"
    _ARRAY_TYPE = "array_type"

    _REFLECT_METHODS: ClassVar[set[str]] = {
        "Invoke", "GetMethod", "CreateInstance",
        "InvokeMember",
    }
    _ASSEMBLY_LOAD: ClassVar[set[str]] = {"Load", "LoadFrom", "LoadFile", "LoadWithPartialName"}

    def __init__(self) -> None:
        self.graph = FileCallGraph()
        self._enclosing: list[str] = []
        self._class_stack: list[ClassDef] = []
        # Namespace nesting; can be ``namespace Foo.Bar { ... }``
        # (one node carrying dotted form) OR nested ``namespace Foo
        # { namespace Bar { ... } }``. Track each segment separately.
        self._ns_stack: list[str] = []
        # Typed-dispatch scope tracking (Tier 2), mirroring the Java
        # walker: ``_field_types`` is a per-class stack (field name →
        # declared type, pre-scanned on class entry); ``_local_types``
        # is the current method's param + local name → declared type.
        self._field_types: list[dict[str, str]] = []
        self._local_types: dict[str, str] = {}

    def walk(self, node) -> None:
        _drive_visit(self, node)

    def _visit(self, node: Node):
        if node.type == self._FILE_NAMESPACE_DECL:
            # C# 10's file-scoped namespace: ``namespace Foo.Bar;``
            # with no braces. The namespace applies to every
            # declaration that follows in the same compilation
            # unit (which are SIBLINGS of this node, not children).
            # Set ``package_name`` once and let the normal recursion
            # continue — don't push/pop the stack because the scope
            # doesn't close.
            name_node = self._first_child_of_type(node, (
                self._QUALIFIED, self._IDENT,
            ))
            if name_node is not None:
                if name_node.type == self._QUALIFIED:
                    parts = self._qualified_parts(name_node)
                else:
                    parts = [name_node.text.decode()]
                self._ns_stack.extend(parts)
                self.graph.package_name = ".".join(self._ns_stack)
            return

        if node.type == self._NAMESPACE_DECL:
            # Braced ``namespace Foo.Bar { ... }`` — applies to the
            # nested declaration_list only.
            name_node = self._first_child_of_type(node, (
                self._QUALIFIED, self._IDENT,
            ))
            if name_node is not None:
                if name_node.type == self._QUALIFIED:
                    parts = self._qualified_parts(name_node)
                else:
                    parts = [name_node.text.decode()]
                self._ns_stack.extend(parts)
                self.graph.package_name = ".".join(self._ns_stack)
                try:
                    for c in node.children:
                        yield c
                finally:
                    for _ in parts:
                        self._ns_stack.pop()
                return
            for c in node.children:
                yield c
            return

        if node.type in (self._CLASS_DECL, self._INTERFACE_DECL,
                         self._STRUCT_DECL, self._RECORD_DECL):
            name_node = self._first_child_of_type(node, (self._IDENT,))
            if name_node is not None:
                bases: list[str] = []
                bl = self._first_child_of_type(node, (self._BASE_LIST,))
                if bl is not None:
                    for sub in bl.children:
                        if sub.type == self._IDENT:
                            bases.append(sub.text.decode())
                        elif sub.type == self._QUALIFIED:
                            qparts = self._qualified_parts(sub)
                            if qparts:
                                bases.append(".".join(qparts))
                cdef = ClassDef(
                    name=name_node.text.decode(),
                    line=node.start_point[0] + 1,
                    bases=bases,
                    nested=bool(self._class_stack) or bool(self._enclosing),
                )
                self.graph.classes.append(cdef)
                self._class_stack.append(cdef)
                # Pre-scan depth-1 fields so a field used before its
                # textual declaration still resolves (Tier 2).
                field_types: dict[str, str] = {}
                body = self._first_child_of_type(node, (self._DECLARATION_LIST,))
                if body is not None:
                    for member in body.children:
                        if member.type == self._FIELD_DECL:
                            vd = self._first_child_of_type(
                                member, (self._VAR_DECLARATION,))
                            field_types.update(self._collect_decl_types(vd))
                self._field_types.append(field_types)
                try:
                    for c in node.children:
                        yield c
                finally:
                    self._class_stack.pop()
                    self._field_types.pop()
                return
            for c in node.children:
                yield c
            return

        if node.type in (self._METHOD_DECL, self._CONSTRUCTOR_DECL):
            name = self._first_child_of_type(node, (self._IDENT,))
            method_name = name.text.decode() if name else "<anon>"
            if self._class_stack and not self._enclosing:
                self._class_stack[-1].methods.append(
                    (method_name, node.start_point[0] + 1),
                )
            self._enclosing.append(method_name)
            saved_locals = self._local_types
            self._local_types = self._collect_param_types(
                self._first_child_of_type(node, (self._PARAMETER_LIST,)))
            try:
                for c in node.children:
                    yield c
            finally:
                self._enclosing.pop()
                self._local_types = saved_locals
            return

        if node.type == self._LOCAL_DECL_STMT:
            # Bind locals in source order (C# requires declare-before-use).
            vd = self._first_child_of_type(node, (self._VAR_DECLARATION,))
            self._local_types.update(self._collect_decl_types(vd))
            for c in node.children:
                yield c
            return

        if node.type == self._USING:
            self._handle_using(node)
            return

        if node.type == self._INVOCATION:
            chain = self._invocation_chain(node)
            if chain:
                line = node.start_point[0] + 1
                caller = self._enclosing[-1] if self._enclosing else None
                # ``this.X()`` inside an instance method → narrow
                # to the enclosing class. C# unqualified ``X()``
                # also dispatches via implicit-this (no module-
                # level functions in C#), so tag length-1 chains
                # too when inside a class.
                receiver_class: str | None = None
                if (self._class_stack
                        and not self._class_stack[-1].nested
                        and self._enclosing
                        and (len(chain) == 1
                             or (len(chain) == 2 and chain[0] == "this"))):
                    receiver_class = self._class_stack[-1].name
                # Typed dispatch (Tier 2): declared type of a simple
                # ``recv.m()`` receiver, when not a this/implicit call.
                receiver_type = (
                    self._resolve_receiver_type(chain)
                    if receiver_class is None else None
                )
                self.graph.calls.append(
                    CallSite(
                        line=line, chain=chain, caller=caller, start_byte=node.start_byte, end_byte=node.end_byte,
                        receiver_class=receiver_class,
                        receiver_type=receiver_type,
                    )
                )
                # Indirection flags
                tail = chain[-1]
                if tail in self._REFLECT_METHODS:
                    self.graph.indirection.add(INDIRECTION_REFLECT)
                # ``Assembly.Load`` / ``Assembly.LoadFrom``
                if (
                    tail in self._ASSEMBLY_LOAD
                    and len(chain) >= 2
                    and chain[-2] == "Assembly"
                ):
                    self.graph.indirection.add(INDIRECTION_IMPORTLIB)
            else:
                # Couldn't reduce to a clean chain — but we should
                # still flag reflection if a known reflect method
                # name appears as the trailing identifier of the
                # invocation's callee subtree.
                tail_name = self._tail_identifier(node)
                if tail_name in self._REFLECT_METHODS:
                    self.graph.indirection.add(INDIRECTION_REFLECT)
            for c in node.children:
                yield c
            return

        for c in node.children:
            yield c

    # ------------------------------------------------------------------
    # Typed-dispatch scope (Tier 2)
    # ------------------------------------------------------------------

    def _type_name(self, type_node: Node) -> str | None:
        """Simple type name from a C# type node, or None for predefined
        types (``int``/``string``/``void``) and unresolvable shapes.
        ``List<Foo>`` → ``List``, ``Foo.Bar`` → ``Bar``, ``Foo?``/``Foo[]``
        → ``Foo``."""
        if type_node is None:
            return None
        t = type_node.type
        if t == self._IDENT:
            return type_node.text.decode("utf-8", errors="replace") or None  # type: ignore[union-attr]
        if t == self._QUALIFIED:
            parts = self._qualified_parts(type_node)
            return parts[-1] if parts else None
        if t == self._GENERIC_NAME:
            ident = self._first_child_of_type(type_node, (self._IDENT,))
            return ident.text.decode() if ident is not None else None
        if t in (self._NULLABLE_TYPE, self._ARRAY_TYPE):
            inner = type_node.child_by_field_name("type") or (
                type_node.children[0] if type_node.children else None)
            return self._type_name(inner)  # type: ignore[arg-type]
        return None  # predefined_type / pointer / tuple / etc.

    def _collect_param_types(self, params_node) -> dict[str, str]:
        """``name → declared type`` for a ``parameter_list`` node."""
        out: dict[str, str] = {}
        if params_node is None:
            return out
        for p in params_node.children:
            if p.type != self._PARAMETER:
                continue
            tn = self._type_name(p.child_by_field_name("type"))
            name = p.child_by_field_name("name")
            if tn and name is not None:
                out[name.text.decode("utf-8", errors="replace")] = tn
        return out

    def _collect_decl_types(self, var_decl_node: Node) -> dict[str, str]:
        """``name → declared type`` for a ``variable_declaration`` (the
        node inside a field_declaration / local_declaration_statement)."""
        out: dict[str, str] = {}
        if var_decl_node is None:
            return out
        tn = self._type_name(var_decl_node.child_by_field_name("type"))  # type: ignore[arg-type]
        if not tn:
            return out
        for c in var_decl_node.children:
            if c.type != self._VAR_DECLARATOR:
                continue
            name = c.child_by_field_name("name") or self._first_child_of_type(
                c, (self._IDENT,))
            if name is not None:
                out[name.text.decode("utf-8", errors="replace")] = tn  # type: ignore[union-attr]
        return out

    def _resolve_receiver_type(self, chain: list[str]) -> str | None:
        """Declared type of a length-2 ``recv.m()`` receiver — a local /
        param then an enclosing-class field. None for ``this``/``base``
        receivers, longer chains, or untyped receivers."""
        if len(chain) != 2 or chain[0] in ("this", "base"):
            return None
        recv = chain[0]
        if recv in self._local_types:
            return self._local_types[recv]
        if self._field_types and recv in self._field_types[-1]:
            return self._field_types[-1][recv]
        return None

    def _handle_using(self, node) -> None:
        # ``using System.Text;`` -> binds last component to full name.
        # ``using JsonNet = Newtonsoft.Json.Linq;`` -> alias.
        # ``using static System.Math;`` -> static-class import.
        target = None
        alias = None
        for c in node.children:
            if c.type == self._QUALIFIED:
                target = c
            # First identifier could be alias name (when followed by '=')
            elif c.type == self._IDENT and alias is None:
                alias = c
        if target is None:
            if alias is not None:
                name = alias.text.decode()
                self.graph.imports[name] = name
            return
        parts = self._qualified_parts(target)
        if not parts:
            return
        full = ".".join(parts)
        if alias is not None and alias.text.decode() != parts[-1]:
            self.graph.imports[alias.text.decode()] = full
        else:
            self.graph.imports[parts[-1]] = full

    def _qualified_parts(self, node) -> list[str]:
        if node.type == self._IDENT:
            return [node.text.decode()]
        if node.type == self._QUALIFIED:
            parts: list[str] = []
            for c in node.children:
                if c.type == self._IDENT:
                    parts.append(c.text.decode())
                elif c.type == self._QUALIFIED:
                    parts = self._qualified_parts(c) + parts
            return parts
        return []

    def _invocation_chain(self, node) -> list[str] | None:
        # invocation_expression: function + argument_list
        callee = None
        for c in node.children:
            if c.type == self._ARG_LIST:
                break
            if c.is_named:
                callee = c
                break
        if callee is None:
            return None
        if callee.type == self._IDENT:
            return [callee.text.decode()]
        if callee.type == self._MEMBER_ACCESS:
            return self._member_access_chain(callee)
        if callee.type == self._QUALIFIED:
            return self._qualified_parts(callee) or None
        return None

    def _member_access_chain(self, node) -> list[str] | None:
        """``a.b.c`` (member_access_expression).

        ``this.X`` and ``base.X`` use unnamed keyword tokens for the
        LHS in tree-sitter-c_sharp — special-cased below."""
        parts: list[str] = []
        cur = node
        while cur is not None and cur.type == self._MEMBER_ACCESS:
            named = [c for c in cur.children if c.is_named]
            if len(named) == 1:
                # Only the trailing name is named — LHS is an
                # unnamed keyword. Check for ``this`` / ``base``.
                has_this = any(
                    not c.is_named and c.type in ("this", "base")
                    for c in cur.children
                )
                if not has_this:
                    return None
                tail = named[-1]
                if tail.type != self._IDENT:
                    return None
                parts.append(tail.text.decode())
                # Synthesise the unnamed-this LHS as the chain head.
                kw = next(
                    (c.type for c in cur.children
                     if not c.is_named and c.type in ("this", "base")),
                    "this",
                )
                parts.append(kw)
                return list(reversed(parts))
            if len(named) < 2:
                return None
            tail = named[-1]
            if tail.type != self._IDENT:
                return None
            parts.append(tail.text.decode())
            cur = named[0]
        if cur is None:
            return None
        if cur.type == self._IDENT:
            parts.append(cur.text.decode())
            return list(reversed(parts))
        if cur.type == self._THIS:
            parts.append("this")
            return list(reversed(parts))
        if cur.type == self._QUALIFIED:
            qparts = self._qualified_parts(cur)
            if not qparts:
                return None
            return qparts + list(reversed(parts))
        return None

    def _tail_identifier(self, node) -> str | None:
        """Return the rightmost simple identifier reachable from
        the invocation's callee subtree. Used as a fallback when
        the chain is too complex to extract cleanly."""
        callee = None
        for c in node.children:
            if c.type == self._ARG_LIST:
                break
            if c.is_named:
                callee = c
                break
        if callee is None:
            return None
        # Walk down member_access tail
        cur = callee
        while cur is not None:
            if cur.type == self._IDENT:
                return cur.text.decode()
            if cur.type == self._MEMBER_ACCESS:
                # last named child is the tail name
                named = [c for c in cur.children if c.is_named]
                if not named:
                    return None
                tail = named[-1]
                if tail.type == self._IDENT:
                    return tail.text.decode()
                cur = tail
                continue
            if cur.type == self._QUALIFIED:
                parts = self._qualified_parts(cur)
                return parts[-1] if parts else None
            return None
        return None

    @staticmethod
    def _first_child_of_type(node, types):
        for c in node.children:
            if c.type in types:
                return c
        return None


# ===========================================================================
# PHP (Composer / Packagist)
# ===========================================================================


def extract_call_graph_php(
    content: str, *, _tree: Any = None,
) -> FileCallGraph:
    r"""Walk a PHP source string via tree-sitter-php and return its
    :class:`FileCallGraph`.

    Returns an empty graph when ``tree_sitter_php`` isn't installed
    or the file is unparseable.

    PHP shapes:

      * ``use Foo\Bar\Baz;`` -> ``imports["Baz"] = "Foo\Bar\Baz"``
      * ``use Foo\Bar as B;`` -> alias
      * ``use function Foo\bar;`` / ``use const Foo\BAR;``
      * ``Baz::method()`` (static) -> chain ``["Baz", "method"]``
      * ``$inst->method()`` -> chain ``["inst", "method"]``
      * ``call_user_func(...)`` /
        ``call_user_func_array(...)`` -> ``INDIRECTION_REFLECT``
      * ``$$var(...)`` (variable variable as call) ->
        ``INDIRECTION_REFLECT``
      * ``eval(...)`` / ``create_function(...)`` ->
        ``INDIRECTION_EVAL``
      * ``include`` / ``require`` (with var) ->
        ``INDIRECTION_DYNAMIC_IMPORT``
    """
    tree = _tree
    if tree is None:
        ts_php = _import_grammar('tree_sitter_php')
        if ts_php is None:
            return FileCallGraph(indirection={INDIRECTION_INCOMPLETE_PARSE})

        try:
            # tree-sitter-php exports php_only / php (with HTML mixed).
            # For .php files we use php_only, but tolerate either.
            # NOT routed through _get_ts_parser because the language
            # resolution path varies (language_php attr vs language()
            # callable vs already-realised Language object) — cache
            # identity-keying would either thrash or mis-hit. Per-call
            # construction here; PHP parses are infrequent enough that
            # the missed cache opportunity is acceptable.
            from tree_sitter import Language as _PHPLanguage
            from tree_sitter import Parser as _PHPParser
            lang_fn = getattr(ts_php, "language_php", None) or ts_php.language()
            if callable(lang_fn):
                lang_fn = lang_fn()
            from core.inventory._ts_cache import bounded
            parser = bounded(_PHPParser(_PHPLanguage(lang_fn)), label="php")
            tree = parser.parse(content.encode("utf-8", errors="replace"))
        except Exception as e:                              # noqa: BLE001
            logger.debug("call_graph: PHP parse failed (%s)", e)
            return FileCallGraph(indirection={INDIRECTION_INCOMPLETE_PARSE})

    walker = _PhpCallGraph()
    walker.walk(tree.root_node)
    if tree.root_node.has_error:
        walker.graph.indirection.add(INDIRECTION_INCOMPLETE_PARSE)
    # Prerequisite for every guarantee-direction consumer: ERROR
    # recovery can re-parent statements, so an ERROR-bearing tree's
    # conditional flags are census/reachability-usable only.
    try:
        walker.graph.parse_errors = bool(tree.root_node.has_error)
    except AttributeError:
        walker.graph.parse_errors = True  # unknown ⇒ not guarantee-grade
    return _attach_symbol_scopes(walker.graph, content, "php", tree)


class _PhpCallGraph:
    """Single-pass tree-sitter-php walk."""

    _NAMESPACE_USE_DECL = "namespace_use_declaration"
    _NAMESPACE_USE_CLAUSE = "namespace_use_clause"
    _NAMESPACE_NAME = "namespace_name"
    _NAMESPACE_DEF = "namespace_definition"
    _QUALIFIED = "qualified_name"
    _NAME = "name"
    _IDENT = "name"          # PHP grammar uses ``name`` for identifiers
    _FUNCTION_DEF = "function_definition"
    _METHOD_DECL = "method_declaration"
    _FUNCTION_CALL = "function_call_expression"
    _SCOPED_CALL = "scoped_call_expression"
    _MEMBER_CALL = "member_call_expression"
    _MEMBER_ACCESS = "member_access_expression"
    _ARGS = "arguments"
    _VAR = "variable_name"
    _DYNAMIC_VAR = "dynamic_variable_name"
    _CLASS_DECL = "class_declaration"
    _INTERFACE_DECL = "interface_declaration"
    _TRAIT_DECL = "trait_declaration"
    _ENUM_DECL = "enum_declaration"
    _BASE_CLAUSE = "base_clause"
    _CLASS_INTERFACE_CLAUSE = "class_interface_clause"

    _REFLECT_FNS: ClassVar[set[str]] = {
        "call_user_func", "call_user_func_array",
        "ReflectionMethod", "ReflectionClass",
    }
    _EVAL_FNS: ClassVar[set[str]] = {"eval", "create_function", "assert"}
    _DYNAMIC_INCLUDE: ClassVar[set[str]] = {
        "include", "include_once", "require", "require_once",
    }
    _INCLUDE_EXPRS: ClassVar[dict[str, str]] = {
        "include_expression": "include",
        "include_once_expression": "include_once",
        "require_expression": "require",
        "require_once_expression": "require_once",
    }
    # Constructs under which execution is not straight-line. An
    # include/define with ANY of these as ancestor is flagged
    # ``conditional`` — conservative in the guarantee direction (a
    # false ``conditional: true`` only withholds a future guarantee;
    # a false ``false`` would fabricate one).
    _CONDITIONAL_NODES: ClassVar[set[str]] = {
        "if_statement", "else_clause", "else_if_clause",
        "switch_statement", "switch_block", "case_statement",
        "default_statement", "while_statement", "do_statement",
        "for_statement", "foreach_statement", "try_statement",
        "catch_clause", "finally_clause", "match_expression",
        "conditional_expression",
    }
    # Short-circuit operators: the RIGHT operand only runs when the
    # left decides so — conditional for edge/define purposes.
    _LOGICAL_OPS: ClassVar[set[str]] = {"or", "and", "xor",
                                        "||", "&&", "??"}
    _ABORT_NAMES: ClassVar[set[str]] = {"die", "exit"}
    # File-scope statement types that keep the guard-eligible
    # PROLOGUE open: declaration/definition statements with no
    # runtime effect on a direct request. Guard evidence is honest
    # only while the file's straight-line prefix is inert — anything
    # executable or output-producing before the guard (calls,
    # assignments, echo/markup, loops, non-guard branches, aborts,
    # returns, goto/labels) means a direct request runs THAT first,
    # so a later "guard" protects nothing (bottom-of-file guards)
    # or never runs at all (post-abort/post-goto plants).
    #: declare_statement is deliberately absent: it is inert only in
    #: its bare-directive form (body-aware check in _prologue_inert).
    _PROLOGUE_INERT_STMTS: ClassVar[set[str]] = {
        "php_tag", "comment", "namespace_definition",
        "namespace_use_declaration", "const_declaration",
        "empty_statement", "function_definition",
        "class_declaration", "interface_declaration",
        "trait_declaration", "enum_declaration",
    }
    # Hostile-content bounds: a planted file with millions of
    # include/define statements must not balloon the checklist.
    _MAX_INCLUDE_EDGES: ClassVar[int] = 4096
    _MAX_DEFINES: ClassVar[int] = 1024
    _MAX_RAW_LEN: ClassVar[int] = 300

    def __init__(self) -> None:
        self.graph = FileCallGraph()
        self._enclosing: list[str] = []
        self._class_stack: list[ClassDef] = []
        # Include-layer state: depth of enclosing conditional
        # constructs, and the constant names of enclosing
        # ``!defined('NAME')`` if-conditions (fallback-define
        # detection).
        self._cond_depth = 0
        self._notdef_guards: list[str] = []
        # Parallel to the conditional depth: the ``defined()``-guard
        # condition of each enclosing conditional (name, negated) —
        # None for non-guard conditionals. Straight-line boundary
        # records consult the top so the phase-1b walk can treat a
        # ``!defined(C)`` abort as a no-op under a bound C.
        self._cond_guard_stack: list[tuple[str, bool] | None] = []
        # Guard-eligibility window (see _PROLOGUE_INERT_STMTS).
        self._guard_prologue_open = True
        self.graph.includes_extracted = True

    def walk(self, node) -> None:
        _drive_visit(self, node)

    def _visit(self, node: Node):
        # Guard-prologue tracking happens exactly where file-scope
        # statements are ITERATED (program children here, braced
        # namespace bodies in the namespace arm) — never via
        # node.parent, which py-tree-sitter resolves by walking from
        # the root (O(depth) per call: a per-node parent check made
        # extraction quadratic in expression depth). Classification
        # runs BEFORE the child is visited, so a guard inside an
        # inert statement still records, while a guard nested in the
        # first payload statement is already ineligible.
        if node.type == "program":
            for c in node.children:
                if (self._guard_prologue_open and c.is_named
                        and not self._prologue_inert(c)):
                    self._guard_prologue_open = False
                yield c
            return

        if node.type == self._NAMESPACE_DEF:
            # ``namespace Foo\Bar;`` — capture as dotted package
            # name. The namespace_name child carries the parts.
            ns_name = self._first_child_of_type(node, (
                self._NAMESPACE_NAME,
            ))
            if ns_name is not None:
                parts = self._namespace_parts(ns_name)
                if parts:
                    self.graph.package_name = ".".join(parts)
            # Descend into the namespace body (declarations live
            # inside compound_statement if braced, or as siblings).
            # Braced-body children are file-scope statements: they
            # get the same prologue classification as program
            # children (yielded directly — the compound wrapper has
            # no handler of its own). Only NAMED children classify:
            # the anonymous `{` / `}` brace tokens are not statements,
            # and classifying them would close the prologue at the
            # opening brace — every guard inside a braced namespace
            # would go blind.
            for c in node.children:
                if c.type == "compound_statement":
                    for s in c.children:
                        if (self._guard_prologue_open and s.is_named
                                and not self._prologue_inert(s)):
                            self._guard_prologue_open = False
                        yield s
                    continue
                yield c
            return

        if node.type in (self._CLASS_DECL, self._INTERFACE_DECL,
                         self._TRAIT_DECL, self._ENUM_DECL):
            name_node = self._first_child_of_type(node, (self._NAME,))
            if name_node is not None:
                bases: list[str] = []
                # ``extends Base`` (single-class inheritance in PHP).
                bc = self._first_child_of_type(node, (self._BASE_CLAUSE,))
                if bc is not None:
                    for sub in bc.children:
                        if sub.type == self._NAME:
                            bases.append(sub.text.decode())
                        elif sub.type == self._QUALIFIED:
                            qparts = self._namespace_parts(sub)
                            if qparts:
                                bases.append(".".join(qparts))
                # ``implements I1, I2`` (multiple interfaces).
                cic = self._first_child_of_type(node, (
                    self._CLASS_INTERFACE_CLAUSE,
                ))
                if cic is not None:
                    for sub in cic.children:
                        if sub.type == self._NAME:
                            bases.append(sub.text.decode())
                        elif sub.type == self._QUALIFIED:
                            qparts = self._namespace_parts(sub)
                            if qparts:
                                bases.append(".".join(qparts))
                cdef = ClassDef(
                    name=name_node.text.decode(),
                    line=node.start_point[0] + 1,
                    bases=bases,
                    nested=bool(self._class_stack) or bool(self._enclosing),
                )
                self.graph.classes.append(cdef)
                self._class_stack.append(cdef)
                try:
                    for c in node.children:
                        yield c
                finally:
                    self._class_stack.pop()
                return
            for c in node.children:
                yield c
            return

        if node.type in (self._FUNCTION_DEF, self._METHOD_DECL,
                         "anonymous_function", "arrow_function"):
            # Anonymous and arrow functions are enclosing scopes like
            # any named function: their bodies run at CALL time, so
            # includes and defines inside them are function_body
            # facts — recording them as file-scope handed the walk
            # unconditional-looking statements that a direct request
            # never executes at load time.
            name = self._first_child_of_type(node, (self._NAME,))
            method_name = name.text.decode() if name else "<anon>"
            if (node.type == self._METHOD_DECL
                    and self._class_stack and not self._enclosing):
                self._class_stack[-1].methods.append(
                    (method_name, node.start_point[0] + 1),
                )
            self._enclosing.append(method_name)
            try:
                for c in node.children:
                    yield c
            finally:
                self._enclosing.pop()
            return

        if node.type == self._NAMESPACE_USE_DECL:
            self._handle_use(node)
            return

        if node.type in (
            self._FUNCTION_CALL, self._SCOPED_CALL, self._MEMBER_CALL,
        ):
            self._handle_call(node)
            for c in node.children:
                yield c
            return

        if node.type in self._INCLUDE_EXPRS:
            self._record_include_edge(node)
            # The lossy file-scoped flag stays for compatibility with
            # existing indirection consumers.
            self.graph.indirection.add(INDIRECTION_DYNAMIC_IMPORT)
            for c in node.children:
                yield c
            return

        if node.type in ("return_statement", "exit_statement",
                         "goto_statement"):
            self._record_boundary(
                node,
                "goto" if node.type == "goto_statement"
                else ("return" if node.type == "return_statement"
                      else "abort"),
            )
            for c in node.children:
                yield c
            return

        if node.type == "if_statement":
            guard = self._not_defined_guard_name(node)
            self._maybe_record_access_guard(node, guard)
            self._cond_depth += 1
            self._cond_guard_stack.append(self._defined_condition(node))
            if guard is not None:
                self._notdef_guards.append(guard)
            try:
                for c in node.children:
                    yield c
            finally:
                if guard is not None:
                    self._notdef_guards.pop()
                self._cond_guard_stack.pop()
                self._cond_depth -= 1
            return

        if node.type in self._CONDITIONAL_NODES:
            self._cond_depth += 1
            self._cond_guard_stack.append(None)
            try:
                for c in node.children:
                    yield c
            finally:
                self._cond_guard_stack.pop()
                self._cond_depth -= 1
            return

        if node.type == "binary_expression":
            # ``defined('X') or die(...)`` at file scope is a
            # direct-access guard; more generally the RIGHT operand
            # of a short-circuit operator executes conditionally.
            self._maybe_record_or_die_guard(node)
            pushed = False
            try:
                for c in node.children:
                    if not pushed and c.type in self._LOGICAL_OPS:
                        self._cond_depth += 1
                        self._cond_guard_stack.append(None)
                        pushed = True
                        continue
                    yield c
            finally:
                if pushed:
                    self._cond_guard_stack.pop()
                    self._cond_depth -= 1
            return

        for c in node.children:
            yield c

    def _handle_use(self, node) -> None:
        for c in node.children:
            if c.type == self._NAMESPACE_USE_CLAUSE:
                self._handle_use_clause(c)

    def _handle_use_clause(self, node) -> None:
        target_parts: list[str] = []
        alias_name: str | None = None
        for c in node.children:
            if c.type in (self._QUALIFIED, self._NAMESPACE_NAME):
                target_parts = self._namespace_parts(c)
            elif c.type == self._NAME:
                if target_parts:
                    alias_name = c.text.decode()
                else:
                    target_parts = [c.text.decode()]
        if not target_parts:
            return
        # Dot-join, matching ``package_name`` and every other
        # language's import bindings: the cross-language resolver
        # compares dot-form module paths, so a backslash-joined
        # binding could never equal any (dot-normalised) OSV symbol
        # module and guaranteed NOT_CALLED for PHP.
        full = ".".join(target_parts)
        bound = alias_name or target_parts[-1]
        self.graph.imports[bound] = full

    def _namespace_parts(self, node) -> list[str]:
        r"""``Foo\Bar\Baz`` (qualified_name with nested
        namespace_name LHS) -> ``["Foo", "Bar", "Baz"]``.

        tree-sitter-php nests deep namespaces: ``qualified_name``
        contains ``namespace_name`` (Foo\Bar) plus a trailing
        ``name`` (Baz). Recurse into any child of type
        ``qualified_name`` / ``namespace_name`` for the LHS.
        """
        parts: list[str] = []
        for c in node.children:
            if c.type == self._NAME:
                parts.append(c.text.decode())
            elif c.type in (self._QUALIFIED, self._NAMESPACE_NAME):
                parts = self._namespace_parts(c) + parts
        return parts

    def _handle_call(self, node: Node) -> None:
        chain = None
        if node.type == self._FUNCTION_CALL:
            chain = self._function_call_chain(node)
        elif node.type == self._SCOPED_CALL:
            chain = self._scoped_call_chain(node)
        elif node.type == self._MEMBER_CALL:
            chain = self._member_call_chain(node)
        if not chain:
            return
        line = node.start_point[0] + 1
        caller = self._enclosing[-1] if self._enclosing else None
        # ``$this->X()`` (already canonicalised to chain ``["this",
        # "X"]`` by _object_chain stripping the $) inside an
        # instance method → narrow to the enclosing class. Bare
        # function calls are NOT implicit-this in PHP — they
        # resolve to namespaced/global functions.
        # ``self::X()`` and ``static::X()`` (late-static-binding)
        # also dispatch on the enclosing class; ``parent::X()``
        # dispatches on the parent (leave None, let resolver
        # search bases).
        # Exactly length 2: in ``$this->helper->render()`` the method
        # belongs to the FIELD's class, not the enclosing one — a
        # wrong tag makes the resolver drop the real caller edge.
        receiver_class: str | None = None
        if (self._class_stack and not self._class_stack[-1].nested
                and self._enclosing
                and len(chain) == 2) and ((node.type == self._MEMBER_CALL
                and chain[0] == "this") or (node.type == self._SCOPED_CALL
              and chain[0] in ("self", "static"))):
            receiver_class = self._class_stack[-1].name
        self.graph.calls.append(
            CallSite(
                line=line, chain=chain, caller=caller, start_byte=node.start_byte, end_byte=node.end_byte,
                receiver_class=receiver_class,
            )
        )
        # Indirection flags
        tail = chain[-1]
        if tail in self._REFLECT_FNS or chain[0] in self._REFLECT_FNS:
            self.graph.indirection.add(INDIRECTION_REFLECT)
        if tail in self._EVAL_FNS or chain[0] in self._EVAL_FNS:
            self.graph.indirection.add(INDIRECTION_EVAL)
        if chain[0] in self._DYNAMIC_INCLUDE:
            self.graph.indirection.add(INDIRECTION_DYNAMIC_IMPORT)
        # define('NAME', …) — walk input for the include graph's
        # per-entry constant-environment resolution (phase 1b).
        if node.type == self._FUNCTION_CALL and len(chain) == 1:
            head = chain[0].lower()
            if head == "define":
                self._record_define(node)
            elif head in self._ABORT_NAMES:
                self._record_boundary(node, "abort")
            elif head == "__halt_compiler":
                self._record_boundary(node, "halt")

    # ---- include layer (structured edges, defines, guards) --------

    def _record_include_edge(self, node) -> None:
        """One include/require expression → structured IncludeEdge.

        Classification goes through the ONE include-argument
        classifier in :mod:`core.inventory.script_handler` (the
        wiring test is the other consumer) — a census of syntactic
        shape, never a resolution verdict.
        """
        from core.inventory.script_handler import classify_include_argument
        if self.graph.includes_truncated:
            return
        if len(self.graph.includes) >= self._MAX_INCLUDE_EDGES:
            self.graph.includes_truncated = True
            return
        arg = None
        for c in node.children:
            if c.is_named:
                arg = c
                break
        while arg is not None and arg.type == "parenthesized_expression":
            inner = None
            for c in arg.children:
                if c.is_named:
                    inner = c
                    break
            if inner is None:
                break
            arg = inner
        raw_full = (arg.text.decode("utf-8", errors="replace")
                    if arg is not None else "")
        cls = classify_include_argument(raw_full)
        raw = raw_full
        if len(raw) > self._MAX_RAW_LEN:
            raw = raw[:self._MAX_RAW_LEN] + "…"
        # Oversized literal material is planted, not path-shaped —
        # drop rather than truncate (a truncated tail would silently
        # mis-match at graph derivation).
        tail = cls.literal_tail
        if tail is not None and len(tail) > 512:
            tail = None
        stem = cls.literal_stem
        if stem is not None and len(stem) > 512:
            stem = None
        self.graph.includes.append(IncludeEdge(
            line=node.start_point[0] + 1,
            keyword=self._INCLUDE_EXPRS[node.type],
            raw=raw,
            shape=cls.shape,
            const_name=cls.const_name,
            literal_tail=tail,
            literal_stem=stem,
            conditional=self._cond_depth > 0,
            position="function_body" if self._enclosing else "file_scope",
            enclosing_function=(
                self._enclosing[-1] if self._enclosing else None),
            span_hash=hashlib.sha256(node.text).hexdigest()[:12],
        ))

    def _record_define(self, node) -> None:
        """Record a literal-named ``define('NAME', …)`` statement."""
        if len(self.graph.defines) >= self._MAX_DEFINES:
            return
        args_node = self._first_child_of_type(node, (self._ARGS,))
        if args_node is None:
            return
        args = [c for c in args_node.children if c.type == "argument"]
        if len(args) < 2:
            return
        name = self._plain_string_value(args[0])
        if name is None or len(name) > 256:
            # Dynamic-named defines can never seed a constant
            # environment; oversized names are planted.
            return
        value = self._plain_string_value(args[1])
        raw_value = None
        if value is None:
            raw_value = args[1].text.decode("utf-8", errors="replace")
            if len(raw_value) > self._MAX_RAW_LEN:
                raw_value = raw_value[:self._MAX_RAW_LEN] + "…"
        elif len(value) > 512:
            # Same planted-material rule as edge tails.
            value, raw_value = None, value[:self._MAX_RAW_LEN] + "…"  # type: ignore[index]
        # ``fallback`` is EXACT-SHAPE-ONLY: precisely one enclosing
        # conditional and it is ``!defined('<same name>')``. Any
        # extra outer conditional (a request-controlled branch around
        # the fallback) makes this an ordinary conditional define —
        # the record cannot express "fallback plus outer condition",
        # so claiming fallback would let the walk bind a constant a
        # direct request may never define.
        exact_fallback = (
            self._cond_depth == 1
            and bool(self._cond_guard_stack)
            and self._cond_guard_stack[-1] == (name, True)
        )
        self.graph.defines.append(IncludeDefine(
            line=node.start_point[0] + 1,
            name=name,
            value=value,
            raw_value=raw_value,
            conditional=self._cond_depth > 0,
            fallback=exact_fallback,
            position="function_body" if self._enclosing else "file_scope",
        ))

    def _plain_string_value(self, arg_node) -> str | None:
        """The argument's plain string-literal value, or None."""
        expr = None
        for c in arg_node.children:
            if c.is_named:
                expr = c
                break
        if expr is None or expr.type not in ("string", "encapsed_string"):
            return None
        parts: list[str] = []
        for c in expr.children:
            if c.type == "string_content":
                parts.append(c.text.decode("utf-8", errors="replace"))
            elif c.type == "escape_sequence":
                t = c.text.decode("utf-8", errors="replace")
                parts.append({"\\\\": "\\", "\\'": "'", '\\"': '"',
                              "\\$": "$"}.get(t, t))
            elif c.is_named:
                return None  # interpolation hole — not a plain literal
        return "".join(parts)

    def _unwrap_parens(self, node):
        cur = node
        while cur is not None and cur.type == "parenthesized_expression":
            nxt = None
            for c in cur.children:
                if c.is_named:
                    nxt = c
                    break
            cur = nxt
        return cur

    def _defined_call_constant(self, call_node) -> str | None:
        """``defined('NAME')`` → ``NAME``; anything else → None."""
        fn = self._first_child_of_type(call_node, (self._NAME,))
        if fn is None or fn.text.decode(
                "utf-8", errors="replace").lower() != "defined":
            return None
        args_node = self._first_child_of_type(call_node, (self._ARGS,))
        if args_node is None:
            return None
        args = [c for c in args_node.children if c.type == "argument"]
        if len(args) != 1:
            return None
        return self._plain_string_value(args[0])

    def _prologue_inert(self, node) -> bool:
        """Whether one file-scope statement keeps guard eligibility
        open. The one rule: an inert WRAPPER is inert only when its
        body/values are — a payload can otherwise hide inside a
        prologue-shaped statement (a declare block body, a
        side-effectful define() value, a ``!defined(NEVER_SET)``
        branch body) and execute on a direct request before the
        guard the wrapper shields."""
        t = node.type
        if t in self._PROLOGUE_INERT_STMTS:
            return True
        if t == "declare_statement":
            # Bare-directive form only: ``declare(ticks=1) f();`` /
            # ``declare(...) { ... }`` execute their body.
            return not any(
                c.is_named and c.type not in ("declare_directive",
                                              "comment")
                for c in node.children)
        if t == "if_statement":
            # ``!defined('N')`` shape AND an inert body: the branch
            # RUNS on a direct request whenever the probed constant
            # is undefined, so a payload body would execute first.
            if self._not_defined_guard_name(node) is None:
                return False
            return all(self._inert_simple_stmt(s)
                       for s in self._if_body_stmts(node))
        if t == "expression_statement":
            return self._inert_simple_stmt(node)
        if t in ("text", "text_interpolation"):
            # Markup output; whitespace-only chunks (and a bare
            # close/open tag pair) stay inert.
            txt = node.text.decode("utf-8", errors="replace")
            for tag in ("?>", "<?php", "<?=", "<?"):
                txt = txt.replace(tag, " ")
            return not txt.strip()
        return False

    def _inert_simple_stmt(self, stmt) -> bool:
        """Whether one statement is prologue-inert on its own:
        abort, include (side-effect-free argument), literal define,
        or the or-die guard expression."""
        if stmt.type in ("comment", "empty_statement"):
            return True
        if self._stmt_is_abort(stmt):
            return True
        expr = stmt
        while expr is not None and expr.type in (
            "expression_statement", "error_suppression_expression",
            "parenthesized_expression",
        ):
            nxt = None
            for c in expr.children:
                if c.is_named:
                    nxt = c
                    break
            expr = nxt
        if expr is None:
            return True  # bare ';'
        if expr.type in self._INCLUDE_EXPRS:
            # Adjudication: an include with an inert ARGUMENT of a
            # RESOLVABLE shape (literal / const_prefix) stays
            # prologue-inert even though the INCLUDED file's payload
            # executes before the guard on a direct request. Scoped
            # precisely, guard evidence claims "THIS file's own
            # below-guard payload is not directly reachable"; the
            # included file keeps its own role, guard, and census
            # attention in the graph, so its exposure is never
            # hidden behind this file's guard — and refusing
            # includes would void guard evidence on the dominant
            # honest idiom (bootstrap requires before the guard).
            # Two shapes DO close the prologue: a side-effectful
            # argument (this statement's own execution — a call
            # computing the path runs right here), and a DYNAMIC
            # include shape: its target carries no
            # role/census attention of its own, so the
            # "included file keeps its own attention" rationale has
            # nothing to attach to — the pre-guard dispatcher risk
            # must stay on THIS file.
            if not self._include_arg_side_effect_free(expr):
                return False
            from core.inventory.script_handler import (
                classify_include_argument,
            )
            arg = None
            for c in expr.children:
                if c.is_named:
                    arg = c
                    break
            while (arg is not None
                    and arg.type == "parenthesized_expression"):
                nxt = None
                for c in arg.children:
                    if c.is_named:
                        nxt = c
                        break
                if nxt is None:
                    break
                arg = nxt
            raw = (arg.text.decode("utf-8", errors="replace")
                   if arg is not None else "")
            return classify_include_argument(raw).shape in (
                "literal", "const_prefix")
        if expr.type == self._FUNCTION_CALL:
            return self._is_literal_define(expr)
        if expr.type == "binary_expression":
            # ``defined('N') or die`` IS the guard — inert.
            return self._or_die_guard_constant(expr) is not None
        return False

    #: Argument-subtree node kinds that EXECUTE when the enclosing
    #: statement runs — a prologue-inert wrapper carrying one is not
    #: inert (seed set, closed over grammar expression kinds).
    _SIDE_EFFECT_NODES: ClassVar[set[str]] = {
        "function_call_expression", "scoped_call_expression",
        "member_call_expression", "nullsafe_member_call_expression",
        "object_creation_expression", "assignment_expression",
        "augmented_assignment_expression", "update_expression",
        "shell_command_expression", "include_expression",
        "include_once_expression", "require_expression",
        "require_once_expression", "ERROR",
    }
    _MAX_ARG_SCAN_NODES: ClassVar[int] = 10_000

    def _include_arg_side_effect_free(self, include_node) -> bool:
        """Whether the include's argument subtree is free of
        executing constructs (calls, assignments, nested includes,
        backticks, parse errors). Bounded single pass — each node
        belongs to at most one file-scope statement, so the total
        cost across a file stays linear; oversized arguments refuse
        toward closing the prologue."""
        stack = [c for c in include_node.children if c.is_named]
        seen = 0
        while stack:
            cur = stack.pop()
            seen += 1
            if seen > self._MAX_ARG_SCAN_NODES:
                return False
            if cur.type in self._SIDE_EFFECT_NODES:
                return False
            stack.extend(c for c in cur.children if c.is_named)
        return True

    def _is_literal_define(self, call_node) -> bool:
        """``define('NAME', <scalar literal>[, <scalar literal>])``
        — the only define shape that is inert on execution (a call
        or expression value runs on a direct request)."""
        fn = self._first_child_of_type(call_node, (self._NAME,))
        if fn is None or fn.text.decode(
                "utf-8", errors="replace").lower() != "define":
            return False
        args_node = self._first_child_of_type(call_node, (self._ARGS,))
        if args_node is None:
            return False
        args = [c for c in args_node.children if c.type == "argument"]
        if len(args) < 2:
            return False
        if self._plain_string_value(args[0]) is None:
            return False
        return all(self._literal_scalar_arg(a) for a in args[1:])

    def _literal_scalar_arg(self, arg_node) -> bool:
        expr = None
        for c in arg_node.children:
            if c.is_named:
                expr = c
                break
        if expr is None:
            return False
        if expr.type in ("integer", "float", "boolean", "null"):
            return True
        if expr.type in ("string", "encapsed_string"):
            return self._plain_string_value(arg_node) is not None
        return False

    def _if_body_stmts(self, node) -> list:
        """The if's consequence statements (braced, colon-syntax, or
        the brace-less single-statement form); else clauses never
        participate."""
        for c in node.children:
            if c.type in ("compound_statement", "colon_block"):
                return [s for s in c.children if s.is_named]
            if c.is_named and c.type not in (
                "parenthesized_expression", "else_clause",
                "else_if_clause",
            ):
                return [c]
        return []

    #: Straight-line boundary records are capped; the overflow entry
    #: keeps the cap honest (the walk treats it as a boundary at that
    #: line — a missed later boundary must never fabricate a
    #: guarantee below it).
    _MAX_BOUNDARIES: ClassVar[int] = 8

    def _record_boundary(self, node, kind: str) -> None:
        """Record a file-scope straight-line boundary statement —
        return / exit / die / goto / __halt_compiler — with the
        enclosing ``defined()``-guard condition when there is exactly
        one enclosing conditional and it is guard-shaped (the
        phase-1b walk no-ops a ``!defined(C)`` abort under a bound
        C, and hard-applies a ``defined(C)`` one)."""
        if self._enclosing:
            return
        bl = self.graph.boundaries
        if bl and bl[-1].get("kind") == "overflow":
            return
        line = node.start_point[0] + 1
        if len(bl) >= self._MAX_BOUNDARIES:
            bl.append({"line": line, "kind": "overflow"})
            return
        entry: dict = {"line": line, "kind": kind}
        if kind in ("return", "abort"):
            if self._cond_depth == 0:
                entry["kind"] = "terminator"
            else:
                entry["kind"] = "conditional_" + kind
                if (self._cond_depth == 1 and self._cond_guard_stack
                        and self._cond_guard_stack[-1] is not None):
                    name, negated = self._cond_guard_stack[-1]
                    entry["guard_constant"] = name
                    entry["guard_negated"] = negated
        bl.append(entry)

    def _defined_condition(self, node) -> tuple[str, bool] | None:
        """(constant, negated) for an ``if (defined('N'))`` /
        ``if (!defined('N'))`` condition, else None."""
        cond = self._first_child_of_type(
            node, ("parenthesized_expression",))
        if cond is None:
            return None
        expr = self._unwrap_parens(cond)
        if expr is None:
            return None
        if expr.type == self._FUNCTION_CALL:
            name = self._defined_call_constant(expr)
            return (name, False) if name is not None else None
        neg = self._not_defined_guard_name(node)
        return (neg, True) if neg is not None else None

    def _not_defined_guard_name(self, node) -> str | None:
        """The N of an ``if (!defined('N'))`` condition, or None."""
        cond = self._first_child_of_type(
            node, ("parenthesized_expression",))
        if cond is None:
            return None
        expr = self._unwrap_parens(cond)
        if expr is None or expr.type != "unary_op_expression":
            return None
        if not any(c.type == "!" for c in expr.children):
            return None
        operand = None
        for c in expr.children:
            if c.is_named:
                operand = c
                break
        # ``!(defined('N'))`` unwraps; ``!!defined('N')`` (inverted —
        # dies when DEFINED) leaves a unary operand and refuses.
        operand = self._unwrap_parens(operand)
        if operand is None or operand.type != self._FUNCTION_CALL:
            return None
        return self._defined_call_constant(operand)

    def _maybe_record_access_guard(self, node, guard: str | None) -> None:
        """``if (!defined('N')) die/exit`` at file scope → the file's
        direct-access guard (role evidence for the include graph).

        Two positional requirements, both hostile-plant defenses:
        unconditional file scope (a guard nested under another branch
        never executes on the plant's terms), and the file's inert
        PROLOGUE still open (see _PROLOGUE_INERT_STMTS) — a guard
        after executable file-scope code either never runs
        (post-abort/post-goto plants) or runs after the payload a
        direct request already executed (bottom-of-file guards), so
        recording it would render a web-reachable handler as a
        guarded library. Adjudicated over demoting guard evidence
        wholesale: prologue-position guards are exactly the honest
        idiom, and the rule needs no cross-statement flow analysis.
        """
        if (guard is None or self._enclosing or self._cond_depth
                or not self._guard_prologue_open
                or self.graph.direct_access_guard is not None):
            return
        for stmt in self._if_body_stmts(node):
            if self._stmt_is_abort(stmt):
                self.graph.direct_access_guard = {
                    "line": node.start_point[0] + 1,
                    "constant": guard,
                }
                return

    def _or_die_guard_constant(self, node) -> str | None:
        """The N of a ``defined('N') or/|| die/exit`` expression, or
        None when the node is not that shape."""
        kids = list(node.children)
        op_i = next((i for i, c in enumerate(kids)
                     if c.type in ("or", "||")), None)
        if op_i is None or op_i == 0 or op_i == len(kids) - 1:
            return None
        left = kids[op_i - 1]
        if left.type != self._FUNCTION_CALL:
            return None
        const = self._defined_call_constant(left)
        if const is None:
            return None
        return const if self._stmt_is_abort(kids[op_i + 1]) else None

    def _maybe_record_or_die_guard(self, node) -> None:
        """``defined('N') or die/exit`` at file scope — the other
        idiomatic direct-access guard spelling. Same positional
        requirements (unconditional scope + open prologue) as the
        if form."""
        if (self._enclosing or self._cond_depth
                or not self._guard_prologue_open
                or self.graph.direct_access_guard is not None):
            return
        const = self._or_die_guard_constant(node)
        if const is not None:
            self.graph.direct_access_guard = {
                "line": node.start_point[0] + 1,
                "constant": const,
            }

    def _stmt_is_abort(self, stmt) -> bool:
        """Whether a statement/expression is a die/exit abort."""
        expr = stmt
        while expr is not None and expr.type in (
            "expression_statement", "error_suppression_expression",
            "parenthesized_expression",
        ):
            nxt = None
            for c in expr.children:
                if c.is_named:
                    nxt = c
                    break
            expr = nxt
        if expr is None:
            return False
        if expr.type == self._NAME:
            return expr.text.decode(
                "utf-8", errors="replace").lower() in self._ABORT_NAMES
        if expr.type == self._FUNCTION_CALL:
            fn = self._first_child_of_type(expr, (self._NAME,))
            return (fn is not None and fn.text.decode(
                "utf-8", errors="replace").lower() in self._ABORT_NAMES)
        return expr.type == "exit_statement"

    def _function_call_chain(self, node) -> list[str] | None:
        # function_call_expression: function (qualified_name | name | variable) + arguments
        for c in node.children:
            if c.type == self._ARGS:
                break
            if c.type in (self._QUALIFIED, self._NAMESPACE_NAME):
                parts = self._namespace_parts(c)
                if parts:
                    return parts
            if c.type == self._NAME:
                return [c.text.decode()]
            if c.type == self._VAR:
                # ``$fn(...)`` — variable callable. Unknowable.
                self.graph.indirection.add(INDIRECTION_REFLECT)
                return None
            if c.type == self._DYNAMIC_VAR:
                # ``$$fn(...)`` — variable-VARIABLE callable
                # (dynamic_variable_name node). Same unknowable
                # dispatch as ``$fn(...)``; without this branch the
                # call fell through with NO flag and the file lost
                # its reflect masking.
                self.graph.indirection.add(INDIRECTION_REFLECT)
                return None
        return None

    def _scoped_call_chain(self, node) -> list[str] | None:
        # scoped_call_expression: scope (Class) :: name + arguments.
        # PHP's ``self::method()`` / ``static::method()`` /
        # ``parent::method()`` use a ``relative_scope`` node holding
        # the keyword. ``Class::method()`` uses a ``name`` or
        # ``qualified_name`` scope.
        scope = None
        method = None
        for c in node.children:
            if c.type == self._ARGS:
                break
            if c.is_named:
                if scope is None:
                    scope = c
                elif method is None:
                    method = c
        if scope is None or method is None:
            return None
        if scope.type == self._NAME:
            scope_parts = [scope.text.decode()]
        elif scope.type in (self._QUALIFIED, self._NAMESPACE_NAME):
            scope_parts = self._namespace_parts(scope)
        elif scope.type == "relative_scope":
            # ``self``/``static``/``parent``. Use the keyword as
            # the chain head so receiver_class can be set when
            # applicable.
            kw = None
            for sub in scope.children:
                if sub.type in ("self", "static", "parent"):
                    kw = sub.type
                    break
            if kw is None:
                return None
            scope_parts = [kw]
        else:
            return None
        return scope_parts + [method.text.decode()]

    def _member_call_chain(self, node) -> list[str] | None:
        # member_call_expression: object -> name + arguments
        obj = None
        method = None
        for c in node.children:
            if c.type == self._ARGS:
                break
            if c.is_named:
                if obj is None:
                    obj = c
                elif method is None:
                    method = c
        if obj is None or method is None:
            return None
        obj_chain = self._object_chain(obj)
        if obj_chain is None:
            return None
        return obj_chain + [method.text.decode()]

    def _object_chain(self, node) -> list[str] | None:
        if node.type == self._VAR:
            return [node.text.decode().lstrip("$")]
        if node.type == self._NAME:
            return [node.text.decode()]
        if node.type == self._MEMBER_ACCESS:
            parts: list[list[str]] = [self._object_chain(c) or [] for c in node.children if c.is_named]
            flat: list[str] = []
            for p in parts:
                flat.extend(p)
            return flat
        if node.type == self._MEMBER_CALL:
            return self._member_call_chain(node)
        return None

    @staticmethod
    def _first_child_of_type(node, types):
        for c in node.children:
            if c.type in types:
                return c
        return None


# ===========================================================================
# C
# ===========================================================================
#
# C semantics differ from the higher-level languages above:
#
#   * No module system. ``#include "foo.h"`` is preprocessor text
#     substitution; there's no qualified-name space the linker
#     exposes by file. ``imports`` records included headers as
#     ``basename(header) -> header path`` so the resolver can
#     match ``foo`` → ``foo.h`` at the call site.
#
#   * Function pointers are first-class. ``fp()`` where ``fp`` is a
#     local variable is statically indistinguishable from a direct
#     call without type-resolution. Walker emits the call with chain
#     ``[<name>]`` and adds ``INDIRECTION_FN_POINTER`` to the
#     indirection set. Resolver downstream can downweight matches.
#
#   * Macros that look like calls (``BUG_ON(...)``,
#     ``container_of(...)``) appear as ``call_expression`` to
#     tree-sitter — the preprocessor isn't run. The walker emits
#     them as regular calls with the macro identifier as chain.
#     Downstream consumers can disambiguate via the inventory's
#     macro list.
#
#   * No classes, no namespaces (C++ handles those separately).

INDIRECTION_FN_POINTER = "fn_pointer"  # C/C++ call through a fn pointer var


def extract_call_graph_c(
    content: str, *, _tree: Any = None,
) -> FileCallGraph:
    """Walk a C source string via tree-sitter-c and return its
    :class:`FileCallGraph`.

    Returns an empty graph when ``tree_sitter_c`` isn't installed or
    the file is unparseable.

    Shapes captured:

      * ``#include "x.h"`` / ``#include <x.h>`` → ``imports``: the
        basename without extension maps to the full header path.
        ``#include "subdir/x.h"`` records both ``x`` → ``subdir/x.h``.
      * ``foo(...)`` → chain ``["foo"]``
      * ``obj.foo(...)`` → chain ``["obj", "foo"]``
        (struct field access via tree-sitter ``field_expression``)
      * ``obj->foo(...)`` → chain ``["obj", "foo"]``
        (pointer-to-struct field access; same node type)
      * ``a.b.c(...)`` / ``a->b->c(...)`` → chain ``["a", "b", "c"]``
      * ``(*fp)(...)`` → chain ``[<name>]`` + ``INDIRECTION_FN_POINTER``
      * ``fp(...)`` where ``fp`` looks like a local variable —
        statically indistinguishable from a direct call; emitted as a
        regular call. Downstream consumers wanting to filter
        function-pointer-likely callees should consult the inventory
        for whether ``fp`` is a known function name.

    Limitations (deliberate, not bugs):

      * Macros that expand to call expressions are not seen as such —
        the walker reads pre-preprocessor source. ``BUG_ON(x)`` is
        emitted as a call to ``BUG_ON``; its expansion (``do { if
        (x) { ... } } while (0)``) is invisible.
      * Typedef'd function-pointer types aren't traced; only the
        syntactic ``(*fp)(...)`` form is recognised as indirection.
      * K&R-style function definitions are accepted by tree-sitter
        but the declarator walk only handles ANSI prototypes for
        signature/parameters extraction.
    """
    tree = _ts_tree(content, "tree_sitter_c", "C", _tree)
    if tree is None:
        return _stamp_call_extraction(FileCallGraph(), content)

    walker = _CCallGraph()
    walker.walk(tree.root_node)
    return _stamp_call_extraction(walker.graph, content, tree)


class _CCallGraph:
    """Single-pass tree-sitter-c walk.

    Maintains a stack of enclosing function names so each emitted
    ``CallSite`` knows its lexical container. The stack is keyed by
    function identifier; for static functions and externs the
    identifier is sufficient because C's single global namespace per
    translation unit means name + file is unique.
    """

    # Top-level constructs.
    _FUNCTION_DEFINITION = "function_definition"
    _PREPROC_INCLUDE = "preproc_include"

    # Declarator wrapping.
    _FUNCTION_DECLARATOR = "function_declarator"
    _POINTER_DECLARATOR = "pointer_declarator"
    _PARENTHESIZED_DECLARATOR = "parenthesized_declarator"
    _ARRAY_DECLARATOR = "array_declarator"
    _INIT_DECLARATOR = "init_declarator"

    # Expressions.
    _CALL_EXPRESSION = "call_expression"
    _FIELD_EXPRESSION = "field_expression"
    _POINTER_EXPRESSION = "pointer_expression"
    _PARENTHESIZED_EXPRESSION = "parenthesized_expression"

    # Leaf names.
    _IDENTIFIER = "identifier"
    _FIELD_IDENTIFIER = "field_identifier"

    # Header strings.
    _STRING_LITERAL = "string_literal"
    _SYSTEM_LIB_STRING = "system_lib_string"
    _STRING_CONTENT = "string_content"

    def __init__(self) -> None:
        self.graph = FileCallGraph()
        self._enclosing: list[str] = []
        self._fn_ptr_vars: set[str] = set()

    # ------------------------------------------------------------------
    # Pre-pass: collect function-pointer variable declarations
    # ------------------------------------------------------------------

    def _collect_fn_ptr_declarations(self, node) -> None:
        """Walk all declaration nodes to find function-pointer variables.

        Matches patterns like ``void (*handler)(int)`` where a
        pointer_declarator wraps a function_declarator.

        Iterative (explicit stack): deep ASTs — openssl's ssl/s3_lib.c
        parses >1000 levels deep — blew Python's recursion limit here
        and dropped the whole file from the inventory.
        """
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type == "declaration":
                self._check_fn_ptr_decl(n)
            stack.extend(n.children)

    def _check_fn_ptr_decl(self, decl_node) -> None:
        """Check if a declaration contains a function-pointer declarator."""
        for child in decl_node.children:
            name = self._extract_fn_ptr_name(child)
            if name:
                self._fn_ptr_vars.add(name)

    @staticmethod
    def _first_child_of_type(node, types):
        for c in node.children:
            if c.type in types:
                return c
        return None

    def _extract_fn_ptr_name(self, node) -> str | None:
        """Name of a function-pointer variable declarator, or None.

        tree-sitter-c nests fn-ptr declarators with the
        ``function_declarator`` OUTERMOST::

            function_declarator
              parenthesized_declarator      ( * name )
                pointer_declarator
                  identifier | array_declarator > identifier

        (an earlier version assumed the inverted nesting —
        pointer_declarator CONTAINING function_declarator — and never
        matched anything, so ``fp()`` calls through declared pointers
        were never flagged as indirection). A pointer RETURN type
        (``void *(*g)(int)``) wraps the function_declarator in one
        more pointer_declarator. Plain prototypes
        (``int proto(int);``) have a bare identifier child, no
        parenthesized_declarator — correctly not matched.
        """
        if node.type == self._INIT_DECLARATOR:
            for c in node.children:
                name = self._extract_fn_ptr_name(c)
                if name:
                    return name
            return None
        if node.type == self._FUNCTION_DECLARATOR:
            for c in node.children:
                if c.type == self._PARENTHESIZED_DECLARATOR:
                    return self._name_inside_ptr_parens(c)
            return None
        if node.type == self._POINTER_DECLARATOR:
            # Pointer return type wrapping the fn-ptr declarator.
            for c in node.children:
                if c.type in (self._FUNCTION_DECLARATOR,
                              self._POINTER_DECLARATOR):
                    name = self._extract_fn_ptr_name(c)
                    if name:
                        return name
            return None
        return None

    def _name_inside_ptr_parens(self, paren_node) -> str | None:
        """Identifier inside ``(*name)`` / ``(**name)`` /
        ``(*name[N])`` — a parenthesized_declarator that must contain
        a pointer_declarator (plain parenthesised names aren't
        function pointers)."""
        cur = self._first_child_of_type(
            paren_node, (self._POINTER_DECLARATOR,),
        )
        while cur is not None:
            ident = self._first_child_of_type(cur, (self._IDENTIFIER,))
            if ident is not None:
                return ident.text.decode("utf-8", errors="replace")
            cur = self._first_child_of_type(
                cur, (self._POINTER_DECLARATOR, self._ARRAY_DECLARATOR,
                      self._PARENTHESIZED_DECLARATOR),
            )
        return None

    # ------------------------------------------------------------------
    # Walk dispatch
    # ------------------------------------------------------------------

    def walk(self, node) -> None:
        # One-time pre-pass (was per-node inside the old recursive
        # walk — O(n^2): the root call already collects every
        # declaration in the file, so per-node re-collection was
        # pure waste).
        self._collect_fn_ptr_declarations(node)
        _drive_visit(self, node)

    def _visit(self, node):
        """Pre-order traversal. Function definitions push their name
        before children are visited; pop on the way back up."""
        t = node.type
        if t == self._PREPROC_INCLUDE:
            self._visit_include(node)
            # Includes don't have function/call children worth walking.
            return
        if t == self._FUNCTION_DEFINITION:
            name = self._function_name(node)
            if name is not None:
                self._enclosing.append(name)
                try:
                    for child in node.children:
                        yield child
                    return
                finally:
                    self._enclosing.pop()
        if t == self._CALL_EXPRESSION:
            self._visit_call(node)
            # Fall through so nested calls inside the arg list are visited.
        for child in node.children:
            yield child

    # ------------------------------------------------------------------
    # Includes
    # ------------------------------------------------------------------

    def _visit_include(self, node) -> None:
        # tree-sitter-c structure:
        #   preproc_include "#include" (string_literal | system_lib_string)
        for child in node.children:
            if child.type == self._STRING_LITERAL:
                # "foo/bar.h" → unwrap the string_content.
                path = self._unwrap_string(child)
                if path:
                    self._record_include(path)
            elif child.type == self._SYSTEM_LIB_STRING:
                # <stdio.h> — the whole text including angle brackets.
                raw = child.text.decode("utf-8", errors="replace").strip()
                if raw.startswith("<") and raw.endswith(">"):
                    path = raw[1:-1]
                    if path:
                        self._record_include(path)

    def _record_include(self, path: str) -> None:
        # basename without extension as the local binding name.
        # ``net/dst.h`` → ``dst``; ``stdio.h`` → ``stdio``.
        from os.path import basename, splitext
        local = splitext(basename(path))[0]
        if local:
            self.graph.imports[local] = path

    # ------------------------------------------------------------------
    # Calls
    # ------------------------------------------------------------------

    def _visit_call(self, node: Node) -> None:
        # call_expression: function (argument_list)
        # The "function" field is the first named child before
        # argument_list.
        callee_node = None
        for c in node.children:
            if c.type == "argument_list":
                break
            if c.is_named:
                callee_node = c
                break
        if callee_node is None:
            _record_unresolved_call(self.graph, node, self._enclosing[-1] if self._enclosing else None, "unsupported_expression")
            return

        chain, is_fn_pointer = self._callee_chain(callee_node)
        if chain is None:
            _record_unresolved_call(self.graph, node, self._enclosing[-1] if self._enclosing else None, "computed_callee")
            return

        if is_fn_pointer or (len(chain) == 1 and chain[0] in self._fn_ptr_vars):
            self.graph.indirection.add(INDIRECTION_FN_POINTER)

        caller = self._enclosing[-1] if self._enclosing else None
        self.graph.calls.append(CallSite(
            line=node.start_point[0] + 1,  # tree-sitter is 0-indexed
            chain=chain,
            caller=caller,
        ))

    def _callee_chain(self, node) -> tuple[list[str] | None, bool]:
        """Resolve the callee expression to an attribute chain.

        Returns (chain, is_fn_pointer). ``chain`` is None when the
        callee shape isn't statically nameable (lambda result,
        subscripted array, complex expression).
        """
        # Unwrap parenthesised expressions: ``(*fp)(...)`` parses as
        # call_expression{parenthesized_expression{pointer_expression{
        # identifier "fp"}}}.
        if node.type == self._PARENTHESIZED_EXPRESSION:
            inner = self._first_named_child(node)
            if inner is None:
                return None, False
            chain, _ = self._callee_chain(inner)
            # Anything inside parens that resolved to a chain is
            # function-pointer-shaped if we unwrap a pointer_expression
            # next.
            return chain, chain is not None and inner.type == self._POINTER_EXPRESSION

        if node.type == self._POINTER_EXPRESSION:
            # ``*fp`` — the pointed-to is the operand.
            inner = self._first_named_child(node)
            if inner is None:
                return None, False
            chain, _ = self._callee_chain(inner)
            return chain, chain is not None

        if node.type == self._IDENTIFIER:
            return [node.text.decode("utf-8", errors="replace")], False

        if node.type == self._FIELD_EXPRESSION:
            return self._field_chain(node), False

        return None, False

    def _field_chain(self, node) -> list[str] | None:
        """Resolve ``a.b.c`` / ``a->b->c`` / mixed → ``["a","b","c"]``."""
        parts: list[str] = []
        cur = node
        # field_expression: argument . | -> field
        while cur is not None and cur.type == self._FIELD_EXPRESSION:
            field_node = None
            for c in cur.children:
                if c.type == self._FIELD_IDENTIFIER:
                    field_node = c
            if field_node is None:
                return None
            parts.append(field_node.text.decode("utf-8", errors="replace"))
            # Operand is the first named child (the "argument" side).
            operand = None
            for c in cur.children:
                if c.is_named and c.type != self._FIELD_IDENTIFIER:
                    operand = c
                    break
            cur = operand
        if cur is None:
            return None
        if cur.type == self._IDENTIFIER:
            parts.append(cur.text.decode("utf-8", errors="replace"))
            return list(reversed(parts))
        # Other tail shapes (subscript, call result) aren't statically
        # nameable; bail out.
        return None

    # ------------------------------------------------------------------
    # Function name extraction
    # ------------------------------------------------------------------

    def _function_name(self, fn_def_node) -> str | None:
        """Find the function identifier inside a function_definition.

        The declarator subtree may be wrapped:
          * ``int foo(...)``           → function_declarator{identifier}
          * ``int *foo(...)``          → pointer_declarator{
                                            function_declarator{identifier}}
          * ``int (*foo)(...)``        → function pointer typedef — NOT a
                                            function definition; tree-sitter
                                            parses this differently, so we
                                            wouldn't be in this branch.
        """
        for c in fn_def_node.children:
            if not c.is_named:
                continue
            if c.type == self._FUNCTION_DECLARATOR:
                return self._declarator_name(c)
            if c.type == self._POINTER_DECLARATOR:
                inner = self._find_function_declarator(c)
                if inner is not None:
                    return self._declarator_name(inner)
        return None

    def _declarator_name(self, fn_declarator_node) -> str | None:
        # function_declarator first named child is the name (identifier)
        # or another declarator that wraps the name.
        for c in fn_declarator_node.children:
            if not c.is_named:
                continue
            if c.type == self._IDENTIFIER:
                return c.text.decode("utf-8", errors="replace")
            if c.type == self._PARENTHESIZED_DECLARATOR:
                inner = self._first_named_child(c)
                if inner is not None and inner.type == self._IDENTIFIER:
                    return inner.text.decode("utf-8", errors="replace")
        return None

    def _find_function_declarator(self, node):
        """Recursively descend through pointer/parenthesized wrappers
        to the inner function_declarator."""
        for c in node.children:
            if c.type == self._FUNCTION_DECLARATOR:
                return c
            if c.type in (self._POINTER_DECLARATOR, self._PARENTHESIZED_DECLARATOR):
                inner = self._find_function_declarator(c)
                if inner is not None:
                    return inner
        return None

    # ------------------------------------------------------------------
    # Small utilities
    # ------------------------------------------------------------------

    @staticmethod
    def _first_named_child(node):
        for c in node.children:
            if c.is_named:
                return c
        return None

    @staticmethod
    def _unwrap_string(string_node) -> str | None:
        """``"foo/bar.h"`` → ``foo/bar.h``."""
        for c in string_node.children:
            if c.type == "string_content":
                return c.text.decode("utf-8", errors="replace")
        # Fallback: strip outer quotes from the raw text.
        raw = string_node.text.decode("utf-8", errors="replace")
        if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
            return raw[1:-1]
        return None


# ===========================================================================
# C++
# ===========================================================================
#
# C++ extends C with classes, namespaces, qualified identifiers,
# destructors, templates. The walker subclasses ``_CCallGraph`` and
# overrides the dispatch + the constructs C doesn't have:
#
#   * ``class_specifier`` / ``struct_specifier`` → ``ClassDef`` entry,
#     class stack pushed for inline-method calls to acquire
#     ``receiver_class``.
#   * In-class method definitions populate ``ClassDef.methods``.
#   * Out-of-line definitions (``int Foo::bar() {...}``) emit calls
#     inside ``bar`` with ``receiver_class="Foo"`` even though the
#     class body isn't lexically enclosing — the qualified declarator
#     carries the class.
#   * ``qualified_identifier`` (``Foo::bar``, ``std::cout``,
#     ``ns::sub::fn``) → chain with ``::``-joined name components.
#   * Inside a class body, a bare ``member()`` call is implicit-this;
#     ``this->member()`` is the explicit form. Both tag the call
#     with ``receiver_class`` = current class.
#   * ``~Foo`` (destructor_name) → name ``~Foo``.
#   * ``template_declaration`` wrappers are descended into; the
#     template itself doesn't appear in the call graph.
#   * Lambdas are opaque: the call expression they appear in is still
#     emitted, but a lambda *call* (``[]{...}()``) returns no chain.

def extract_call_graph_cpp(
    content: str, *, _tree: Any = None,
) -> FileCallGraph:
    """Walk a C++ source string via tree-sitter-cpp and return its
    :class:`FileCallGraph`.

    Returns an empty graph when ``tree_sitter_cpp`` isn't installed or
    the file is unparseable.

    Shapes captured (in addition to all C shapes — see
    :func:`extract_call_graph_c`):

      * ``Foo::bar(...)`` → chain ``["Foo", "bar"]``
      * ``std::cout`` (used as a callee chain root) → chain
        ``["std", "cout", ...]``
      * ``namespace ns { void f() {...} }`` → ``f`` is recorded
        bare; we do NOT prepend namespace to the function name
        (the inventory's resolver matches on bare names today;
        prepending would create a second namespace-resolution
        problem for downstream).
      * ``class Foo { void bar(); }`` → ``ClassDef(name="Foo",
        methods=[("bar", line), ...])`` in
        ``FileCallGraph.classes``.
      * ``int Foo::bar() {...}`` (out-of-line) → ``bar`` is pushed
        as the caller name (matches the C convention); calls inside
        bar's body tagged with ``receiver_class="Foo"``.
      * ``this->member()`` inside class body → chain ``["this",
        "member"]`` + ``receiver_class`` = enclosing class.
      * Bare ``member()`` inside class body → chain ``["member"]``;
        treated as implicit-this only when the name is in the
        current class's method list — otherwise emitted as a plain
        call.

    Out of scope at this revision:

      * Template instantiation. ``vector<int>`` callees emit the
        bare ``vector`` (the type-args are dropped). Method-template
        calls are emitted with the bare method name.
      * Operator overloading. ``a + b`` doesn't emit a call to
        ``operator+`` even though it resolves to one.
      * Implicit conversion / constructor calls. Only syntactic
        calls are emitted.
      * ``using namespace ns;`` doesn't fold ``ns::`` qualifiers off
        of subsequent calls.
    """
    tree = _ts_tree(content, "tree_sitter_cpp", "C++", _tree)
    if tree is None:
        return FileCallGraph(indirection={INDIRECTION_INCOMPLETE_PARSE})

    walker = _CppCallGraph()
    walker.walk(tree.root_node)
    if tree.root_node.has_error:
        walker.graph.indirection.add(INDIRECTION_INCOMPLETE_PARSE)
    return _attach_symbol_scopes(walker.graph, content, "cpp", tree)


class _CppCallGraph(_CCallGraph):
    """C++ walker. Reuses C base for includes, field expressions,
    pointer-call indirection, and ANSI declarator name extraction;
    adds class/struct/namespace/qualified-id handling."""

    # Class-body constructs.
    _CLASS_SPECIFIER = "class_specifier"
    _STRUCT_SPECIFIER = "struct_specifier"
    _FIELD_DECLARATION_LIST = "field_declaration_list"
    _BASE_CLASS_CLAUSE = "base_class_clause"
    _NAMESPACE_DEFINITION = "namespace_definition"

    # Qualified names.
    _QUALIFIED_IDENTIFIER = "qualified_identifier"
    _NAMESPACE_IDENTIFIER = "namespace_identifier"
    _TEMPLATE_TYPE = "template_type"
    _TEMPLATE_FUNCTION = "template_function"
    _TEMPLATE_DECLARATION = "template_declaration"

    # Special name shapes.
    _DESTRUCTOR_NAME = "destructor_name"
    _OPERATOR_NAME = "operator_name"
    _TYPE_IDENTIFIER = "type_identifier"

    # tree-sitter-cpp emits the keyword ``this`` as its own node type
    # named literally ``"this"``. It appears as the operand inside
    # ``field_expression`` for ``this->member`` / ``this.member``.
    _THIS = "this"

    # In-class method declaration: ``field_declaration`` wraps a
    # ``function_declarator``. Tracking these populates
    # ``ClassDef.methods`` even when the body lives out-of-line.
    _FIELD_DECLARATION = "field_declaration"

    def __init__(self) -> None:
        super().__init__()
        self._class_stack: list[ClassDef] = []
        # Namespace nesting stack. Each entry is a segment name
        # (e.g. ``ns`` for ``namespace ns { ... }``; ``a``, ``b``
        # for ``namespace a::b { ... }``). The dotted join feeds
        # ``graph.package_name`` for resolver canonicalisation —
        # parity with Java/C#/PHP/Ruby/Go.
        self._ns_stack: list[str] = []

    # ------------------------------------------------------------------
    # Walk dispatch
    # ------------------------------------------------------------------

    def walk(self, node) -> None:
        # Same fn-pointer pre-pass as the C walker: this override
        # previously skipped it, so C++ files never populated
        # _fn_ptr_vars and ``fp()`` calls through declared pointers
        # were never flagged INDIRECTION_FN_POINTER.
        self._collect_fn_ptr_declarations(node)
        _drive_visit(self, node)

    def _visit(self, node):
        t = node.type
        if t == self._PREPROC_INCLUDE:
            self._visit_include(node)
            return
        if t == self._NAMESPACE_DEFINITION:
            yield from self._visit_namespace_definition(node)
            return
        if t in (self._CLASS_SPECIFIER, self._STRUCT_SPECIFIER):
            yield from self._visit_class_specifier(node)
            return  # children are visited inside _visit_class_specifier
        if t == self._FUNCTION_DEFINITION:
            yield from self._visit_function_definition(node)
            return
        if t == self._CALL_EXPRESSION:
            self._visit_call(node)
            # Fall through — nested calls in arg list still walked.
        if t == "field_initializer":
            self._visit_field_initializer(node)
            # Fall through — nested calls inside the argument_list
            # (e.g. ``Base(helper())``) still need to be walked.
        yield from node.children

    # ------------------------------------------------------------------
    # Namespace
    # ------------------------------------------------------------------

    def _visit_namespace_definition(self, node):
        """``namespace ns { ... }`` / ``namespace a::b { ... }`` —
        push namespace segments and walk the body. Anonymous
        namespaces (``namespace { ... }`` with no name) push
        nothing — the body's symbols have internal linkage but
        no qualified-name prefix in the call graph."""
        parts: list[str] = []
        for c in node.children:
            if c.type == "namespace_identifier":
                parts.append(c.text.decode("utf-8", errors="replace"))
            elif c.type == "nested_namespace_specifier":
                # ``a::b`` — multiple namespace_identifier children.
                parts.extend(sub.text.decode("utf-8", errors="replace") for sub in c.children if sub.type == "namespace_identifier")
        self._ns_stack.extend(parts)
        if self._ns_stack:
            self.graph.package_name = ".".join(self._ns_stack)
        try:
            for c in node.children:
                yield c
        finally:
            for _ in parts:
                self._ns_stack.pop()
            # Deepest-wins: don't decrement ``package_name`` when a
            # nested namespace closes. ``namespace outer { namespace
            # inner { ... } }`` should produce ``package_name=
            # "outer.inner"`` (the deepest scope, where the class
            # actually lives). Restoring to the outer dotted form on
            # close would lose the inner segment that's typically
            # the more useful canonical form for cross-file
            # canonicalisation. Matches Ruby's module-nesting
            # convention.

    # ------------------------------------------------------------------
    # Class / struct
    # ------------------------------------------------------------------

    def _visit_class_specifier(self, node: Node):
        name = self._class_name(node)
        if name is None:
            # Anonymous struct/class — skip class-stack tracking but
            # still descend so inner calls aren't lost.
            yield from node.children
            return
        bases = self._extract_bases(node)
        cdef = ClassDef(
            name=name,
            line=node.start_point[0] + 1,
            bases=bases,
            nested=bool(self._class_stack) or bool(self._enclosing),
        )
        # Pre-pass: collect method declarations from the class body
        # before descending. This populates ``cdef.methods`` so that
        # in-class call-receiver inference works on the very first
        # call site visited; without this, the methods list would
        # only fill as inline definitions get walked, leaving early
        # calls untagged.
        self._collect_method_declarations(node, cdef)
        self.graph.classes.append(cdef)
        self._class_stack.append(cdef)
        try:
            yield from node.children
        finally:
            self._class_stack.pop()

    def _collect_method_declarations(self, class_node, cdef: ClassDef) -> None:
        """Scan a ``class_specifier`` / ``struct_specifier`` body for
        method *declarations* + *inline definitions*. Populates
        ``cdef.methods`` BEFORE the body walk so receiver-class
        inference works on the very first call site visited.

        Three method shapes appear inside a class body:
          * ``field_declaration`` — declared method (no body); has a
            return-type child + function_declarator child.
          * ``declaration`` — destructors / constructors (no return
            type).
          * ``function_definition`` — inline method with a body.
            This is the typical shape for header-defined methods
            and is what the original PR-527 pre-pass missed —
            inline ``helper()`` calls from a sibling method
            walked first would fail to find ``helper`` in the
            methods set and miss receiver_class tagging.
        """
        body = None
        for c in class_node.children:
            if c.type == self._FIELD_DECLARATION_LIST:
                body = c
                break
        if body is None:
            return
        for member in body.children:
            # ``template<T> T get();`` and ``template<T> void m() {}``
            # wrap the declaration / function_definition inside a
            # ``template_declaration`` node. Unwrap one level so the
            # inner declarator is reachable from the same loop.
            target = member
            if target.type == self._TEMPLATE_DECLARATION:
                for sub in target.children:
                    if sub.type in (
                        self._FIELD_DECLARATION, "declaration",
                        self._FUNCTION_DEFINITION,
                    ):
                        target = sub
                        break
                else:
                    continue
            if target.type not in (self._FIELD_DECLARATION, "declaration",
                                    self._FUNCTION_DEFINITION):
                continue
            for sub in target.children:
                if sub.type == self._FUNCTION_DECLARATOR:
                    name = self._declarator_name_cpp(sub)
                    if name:
                        cdef.methods.append(
                            (name, target.start_point[0] + 1),
                        )
                    break

    def _class_name(self, node) -> str | None:
        # class_specifier: "class" type_identifier base_class_clause? body
        for c in node.children:
            if c.type == self._TYPE_IDENTIFIER:
                return c.text.decode("utf-8", errors="replace")
        return None

    def _extract_bases(self, node) -> list[str]:
        """Parse ``: public Foo, protected Bar`` into ``["Foo",
        "Bar"]``. Access specifiers are dropped; only the type names
        survive. ``Foo<T>`` (template_type) base is reduced to
        ``Foo`` — type args are erased for the same reason
        template_function callees emit the bare name."""
        bases: list[str] = []
        for c in node.children:
            if c.type != self._BASE_CLASS_CLAUSE:
                continue
            for sub in c.children:
                if not sub.is_named:
                    continue
                if sub.type == self._TYPE_IDENTIFIER:
                    bases.append(sub.text.decode("utf-8", errors="replace"))
                elif sub.type == self._QUALIFIED_IDENTIFIER:
                    parts = self._qualified_parts(sub)
                    if parts:
                        bases.append("::".join(parts))
                elif sub.type == self._TEMPLATE_TYPE:
                    inner = None
                    for ti in sub.children:
                        if ti.type == self._TYPE_IDENTIFIER:
                            inner = ti
                            break
                    if inner is not None:
                        bases.append(
                            inner.text.decode("utf-8", errors="replace"),
                        )
        return bases

    # ------------------------------------------------------------------
    # Function definitions
    # ------------------------------------------------------------------

    def _visit_function_definition(self, node: Node):
        name = self._function_name(node)
        qualified_class = self._qualified_class_from_declarator(node)
        if name is None:
            # Couldn't resolve; still descend to catch nested calls.
            for c in node.children:
                yield c
            return

        # In-class inline method: record method on the current
        # class — UNLESS the pre-pass already captured it
        # (collect_method_declarations now picks up function_definition
        # too, so a second append here would duplicate the entry).
        if self._class_stack and qualified_class is None:
            current_class = self._class_stack[-1]
            method_line = node.start_point[0] + 1
            already = any(
                m_name == name and m_line == method_line
                for m_name, m_line in current_class.methods
            )
            if not already:
                current_class.methods.append((name, method_line))

        # Push enclosing function name. For out-of-line methods, also
        # synthesise a transient ClassDef-like context so calls inside
        # tag receiver_class correctly. The synthetic ClassDef
        # inherits the *real* class's methods list (looked up by name
        # from already-collected classes); without that inheritance,
        # bare in-class call inference (e.g. ``setup()`` inside
        # ``Widget::run``, where ``setup`` is a sibling method) can't
        # fire because the synthetic's methods list would be empty.
        # Forward references (out-of-line definition appears before
        # the class declaration) degrade to empty-methods — a real
        # but accepted gap; the lookup falls back to the body-walk
        # collecting the class later in the file, which then helps
        # any subsequent definitions.
        synthetic_class: ClassDef | None = None
        if qualified_class is not None and not self._class_in_stack(qualified_class):
            real = self._lookup_class(qualified_class)
            if real is not None:
                synthetic_class = ClassDef(
                    name=qualified_class,
                    line=real.line,
                    bases=list(real.bases),
                    methods=list(real.methods),
                    nested=real.nested,
                )
            else:
                synthetic_class = ClassDef(
                    name=qualified_class, line=0, nested=False,
                )
            self._class_stack.append(synthetic_class)
        self._enclosing.append(name)
        try:
            for c in node.children:
                yield c
        finally:
            self._enclosing.pop()
            # The synthetic class is the top of the stack iff no
            # other class_specifier pushed during the body.
            if (synthetic_class is not None
                    and self._class_stack
                    and self._class_stack[-1] is synthetic_class):
                self._class_stack.pop()

    def _class_in_stack(self, name: str) -> bool:
        return any(c.name == name for c in self._class_stack)

    def _lookup_class(self, name: str) -> ClassDef | None:
        """Find a previously-recorded class by name. Returns None on
        forward references (the class hasn't been visited yet)."""
        for c in self.graph.classes:
            if c.name == name:
                return c
        return None

    def _function_name(self, fn_def_node) -> str | None:
        """C++ declarators can be qualified (``Foo::bar``), template-
        parameterised, or destructors (``~Foo``). Walk through wrapping
        declarators to find the innermost name."""
        for c in fn_def_node.children:
            if not c.is_named:
                continue
            if c.type == self._FUNCTION_DECLARATOR:
                return self._declarator_name_cpp(c)
            if c.type == self._POINTER_DECLARATOR:
                inner = self._find_function_declarator(c)
                if inner is not None:
                    return self._declarator_name_cpp(inner)
        return None

    def _declarator_name_cpp(self, fn_declarator_node) -> str | None:
        """Like the C version but accepts qualified_identifier
        (returns just the trailing name), destructor_name, and
        operator_name."""
        for c in fn_declarator_node.children:
            if not c.is_named:
                continue
            if c.type == self._IDENTIFIER:
                return c.text.decode("utf-8", errors="replace")
            if c.type == self._FIELD_IDENTIFIER:
                return c.text.decode("utf-8", errors="replace")
            if c.type == self._QUALIFIED_IDENTIFIER:
                parts = self._qualified_parts(c)
                if parts:
                    return parts[-1]
            if c.type == self._DESTRUCTOR_NAME:
                return c.text.decode("utf-8", errors="replace")
            if c.type == self._OPERATOR_NAME:
                return c.text.decode("utf-8", errors="replace")
            if c.type == self._PARENTHESIZED_DECLARATOR:
                inner = self._first_named_child(c)
                if inner is not None:
                    if inner.type == self._IDENTIFIER:
                        return inner.text.decode("utf-8", errors="replace")
                    if inner.type == self._QUALIFIED_IDENTIFIER:
                        parts = self._qualified_parts(inner)
                        if parts:
                            return parts[-1]
        return None

    def _qualified_class_from_declarator(self, fn_def_node) -> str | None:
        """If the function's declarator is ``Foo::bar`` (out-of-line
        method), return ``"Foo"``. Otherwise None."""
        for c in fn_def_node.children:
            if not c.is_named:
                continue
            if c.type == self._FUNCTION_DECLARATOR:
                return self._qualified_class_from_fn_declarator(c)
            if c.type == self._POINTER_DECLARATOR:
                inner = self._find_function_declarator(c)
                if inner is not None:
                    return self._qualified_class_from_fn_declarator(inner)
        return None

    def _qualified_class_from_fn_declarator(self, fn_declarator_node) -> str | None:
        for c in fn_declarator_node.children:
            if not c.is_named:
                continue
            if c.type == self._QUALIFIED_IDENTIFIER:
                parts = self._qualified_parts(c)
                if len(parts) >= 2:
                    # ``A::B::method`` → out-of-line method of ``B``.
                    return parts[-2]
        return None

    # ------------------------------------------------------------------
    # Qualified-identifier parsing
    # ------------------------------------------------------------------

    def _qualified_parts(self, qualified_node) -> list[str]:
        """``Foo::bar`` → ``["Foo", "bar"]``;
        ``ns::sub::fn`` → ``["ns", "sub", "fn"]``.

        Tree-sitter-cpp models this recursively: ``qualified_identifier``
        has ``namespace_identifier`` + nested ``qualified_identifier``
        or terminal ``identifier`` / ``destructor_name`` /
        ``field_identifier`` / ``template_function``."""
        parts: list[str] = []
        cur = qualified_node
        while cur is not None and cur.type == self._QUALIFIED_IDENTIFIER:
            # Pre-order children: namespace_identifier, then nested.
            head = None
            tail = None
            for c in cur.children:
                if not c.is_named:
                    continue
                if head is None:
                    head = c
                else:
                    tail = c
                    break
            if head is None:
                return parts
            if tail is None and head.type == self._QUALIFIED_IDENTIFIER:
                # Leading global :: wraps the remaining qualified identifier;
                # it is qualification syntax, not a missing name segment.
                cur = head
                continue
            parts.append(self._name_token(head))
            cur = tail
        if cur is None:
            return [p for p in parts if p]
        # Terminal at the right-hand side.
        last = self._name_token(cur)
        if last:
            parts.append(last)
        return [p for p in parts if p]

    def _name_token(self, node) -> str:
        """Extract a printable name from any of the leaf-name node
        types tree-sitter-cpp uses inside qualified expressions."""
        if node.type in (
            self._IDENTIFIER, self._NAMESPACE_IDENTIFIER,
            self._TYPE_IDENTIFIER, self._FIELD_IDENTIFIER,
            self._DESTRUCTOR_NAME, self._OPERATOR_NAME,
        ):
            return node.text.decode("utf-8", errors="replace")
        if node.type in (self._TEMPLATE_TYPE, self._TEMPLATE_FUNCTION):
            # ``vector<int>`` / ``f<T>`` — emit the bare name; drop
            # template args (out of scope this revision).
            for c in node.children:
                if not c.is_named:
                    continue
                if c.type in (self._IDENTIFIER, self._TYPE_IDENTIFIER):
                    return c.text.decode("utf-8", errors="replace")
            return ""
        return ""

    def visit_arg(self, node: ast.arg) -> None:
        # Annotation syntax is not the named function's executing body.
        # Preserve raw lexical calls, but give no exact caller authority.
        self._implicit_depth += 1
        try:
            self.generic_visit(node)
        finally:
            self._implicit_depth -= 1

    def _visit_annotation_type_parameter(self, node) -> None:
        # Bounds/defaults belong to lazy annotation scopes, including class
        # type parameters visited outside any function-header traversal.
        self._implicit_depth += 1
        try:
            self.generic_visit(node)
        finally:
            self._implicit_depth -= 1

    visit_TypeVar = _visit_annotation_type_parameter
    visit_TypeVarTuple = _visit_annotation_type_parameter
    visit_ParamSpec = _visit_annotation_type_parameter

    def visit_TypeAlias(self, node: ast.TypeAlias) -> None:
        # Python 3.14 TypeAlias value and type-parameter bounds/defaults are
        # lazy annotation scopes, not the enclosing named function's body.
        # Preserve generic AST observation order (name has no calls), but
        # never turn these raw lexical sites into an exact caller proof.
        self._implicit_depth += 1
        self._type_alias_depth += 1
        try:
            self.generic_visit(node)
        finally:
            self._type_alias_depth -= 1
            self._implicit_depth -= 1

    # ------------------------------------------------------------------
    # Calls (override to set receiver_class + handle qualified callees)
    # ------------------------------------------------------------------

    def _callee_chain(self, node) -> tuple[list[str] | None, bool]:
        # Extension: qualified_identifier as a callee.
        if node.type == self._QUALIFIED_IDENTIFIER:
            parts = self._qualified_parts(node)
            return (parts or None), False
        if node.type == self._FIELD_EXPRESSION:
            # Override C base: field_expression in C++ may root on
            # ``this`` (own node type) rather than an identifier.
            return self._field_chain_cpp(node), False
        if node.type == self._TEMPLATE_FUNCTION:
            # ``get<int>()`` — callee is template_function wrapping
            # an identifier + template_argument_list. Emit just the
            # identifier; downstream tools match on the bare name,
            # template args are erased.
            for c in node.children:
                if c.type == self._IDENTIFIER:
                    return [c.text.decode("utf-8", errors="replace")], False
            return None, False
        return super()._callee_chain(node)

    def _field_chain_cpp(self, node) -> list[str] | None:
        """C++ ``a.b.c`` / ``a->b->c`` / ``this->member`` resolution.

        Same as the C base's ``_field_chain`` but accepts ``this`` as
        a terminal (rendered as the literal string ``"this"`` in the
        chain), and handles a qualified_identifier at the root
        (``ns::var.field`` is legal C++)."""
        parts: list[str] = []
        cur = node
        while cur is not None and cur.type == self._FIELD_EXPRESSION:
            # The field side is either a plain ``field_identifier``
            # (``a.b``) or a ``template_method`` wrapping one
            # (``a.b<T>()``). For the template case, recover the
            # inner field_identifier — template args are dropped.
            field_node = None
            for c in cur.children:
                if c.type == self._FIELD_IDENTIFIER:
                    field_node = c
                elif c.type == "template_method":
                    for sub in c.children:
                        if sub.type == self._FIELD_IDENTIFIER:
                            field_node = sub
                            break
                elif c.type == "dependent_name":
                    # ``c.template put<int>()`` — dependent-name
                    # disambiguation. Wraps ``template_method``
                    # which wraps the field_identifier. Same
                    # erasure: drop template args, keep the name.
                    for sub in c.children:
                        if sub.type == "template_method":
                            for inner in sub.children:
                                if inner.type == self._FIELD_IDENTIFIER:
                                    field_node = inner
                                    break
                            break
                        if sub.type == self._FIELD_IDENTIFIER:
                            field_node = sub
                            break
            if field_node is None:
                return None
            parts.append(field_node.text.decode("utf-8", errors="replace"))
            operand = None
            for c in cur.children:
                if c.is_named and c.type not in (
                    self._FIELD_IDENTIFIER, "template_method",
                ):
                    operand = c
                    break
            cur = operand
        if cur is None:
            return None
        if cur.type == self._IDENTIFIER:
            parts.append(cur.text.decode("utf-8", errors="replace"))
            return list(reversed(parts))
        if cur.type == self._THIS:
            parts.append("this")
            return list(reversed(parts))
        if cur.type == self._QUALIFIED_IDENTIFIER:
            head = self._qualified_parts(cur)
            if not head:
                return None
            return head + list(reversed(parts))
        if cur.type == "compound_literal_expression":
            # ``Foo{}.method()`` / ``vector<int>{}.size()`` — the
            # operand is an unnamed temporary of type Foo. Recover
            # the type name for the chain head so a target named
            # ``Foo.method`` still matches; type args are erased
            # (same as template_function callee handling). Loses
            # namespace prefix (we'd need symbol resolution to
            # know it).
            type_name = self._compound_literal_type_name(cur)
            if type_name is not None:
                parts.append(type_name)
                return list(reversed(parts))
            return None
        return None

    def _compound_literal_type_name(self, node) -> str | None:
        """Pull the type's bare name from a compound_literal_expression.
        Handles plain ``Foo{}`` (type_identifier) and templated
        ``vector<int>{}`` (template_type → type_identifier)."""
        for c in node.children:
            if c.type == self._TYPE_IDENTIFIER:
                return c.text.decode("utf-8", errors="replace")
            if c.type == self._TEMPLATE_TYPE:
                for sub in c.children:
                    if sub.type == self._TYPE_IDENTIFIER:
                        return sub.text.decode("utf-8", errors="replace")
        return None

    def _visit_call(self, node: Node) -> None:
        callee_node = None
        for c in node.children:
            if c.type == "argument_list":
                break
            if c.is_named:
                callee_node = c
                break
        if callee_node is None:
            return

        chain, is_fn_pointer = self._callee_chain(callee_node)
        if chain is None:
            return

        # Same declared-pointer check as the C walker: a bare
        # ``handler(1)`` through a collected fn-ptr variable is
        # indirect dispatch even without the ``(*handler)`` deref.
        if is_fn_pointer or (
                len(chain) == 1 and chain[0] in self._fn_ptr_vars):
            self.graph.indirection.add(INDIRECTION_FN_POINTER)

        caller = self._enclosing[-1] if self._enclosing else None
        receiver_class = self._infer_receiver_class(chain)

        self.graph.calls.append(CallSite(
            line=node.start_point[0] + 1,
            start_byte=node.start_byte, end_byte=node.end_byte,
            chain=chain,
            caller=caller,
            receiver_class=receiver_class,
        ))

    def _visit_field_initializer(self, node: Node) -> None:
        """Constructor initialiser list entry: ``Base(x)`` or
        ``member_(0)``. The field_identifier child names either:
          * a base class (delegating constructor call) — semantically
            a call to ``Base::Base``;
          * a data member (initialiser with value, not a call).
        Without symbol-table access we can't distinguish, so emit
        both as CallSite chains. Downstream resolver narrows via
        the class context — a target named ``Base`` lookup matches
        the base-constructor case; targets named after the member
        get a benign no-op (member name isn't in any class's
        methods list, so reachability returns NOT_CALLED).

        Bare member-init ``m_(0)`` is over-reporting but contained.
        Base-constructor delegation is the load-bearing case for
        SCA reachability against subclass-of-known-base sinks.
        """
        name_node = None
        for c in node.children:
            if c.type == self._FIELD_IDENTIFIER:
                name_node = c
                break
            if c.type == "template_method":
                # ``Base<T>(args)`` — template form of init list entry.
                # Drop template args; recover the inner field_identifier.
                for sub in c.children:
                    if sub.type == self._FIELD_IDENTIFIER:
                        name_node = sub
                        break
                if name_node is not None:
                    break
        if name_node is None:
            return
        name = name_node.text.decode("utf-8", errors="replace")  # type: ignore[union-attr]
        caller = self._enclosing[-1] if self._enclosing else None
        # No receiver_class tag — initialiser-list entries dispatch
        # on the literal name (base class or member), not on the
        # enclosing class's method set.
        self.graph.calls.append(CallSite(
            line=node.start_point[0] + 1,
            start_byte=node.start_byte, end_byte=node.end_byte,
            chain=[name],
            caller=caller,
            receiver_class=None,
        ))

    def _infer_receiver_class(self, chain: list[str]) -> str | None:
        """Tag ``receiver_class`` when the callee shape pins it.

        Rules (deliberately narrow to avoid wrong tags):
          * ``this->member`` (chain == ["this", X]) → current class
          * Inside class body, bare ``X()`` where X is in the
            class's method list → current class
          * Out-of-line methods (synthetic class on stack) — same
            rules apply

        We do NOT tag ``obj.method()`` calls (chain length >= 2 with
        non-``this`` root) — the receiver type isn't statically
        resolvable from this walk.
        """
        if not self._class_stack:
            return None
        top = self._class_stack[-1]
        if top.nested:
            # Mirrors Python walker's conservatism for nested classes.
            return None
        if len(chain) == 2 and chain[0] == "this":
            return top.name
        if len(chain) == 1:
            method_names = {m[0] for m in top.methods}
            if chain[0] in method_names:
                return top.name
        return None


def extract_call_graph_lua(
    content: str, *, _tree: Any = None,
) -> FileCallGraph:
    """Walk a Lua source string via tree-sitter-lua and return its
    :class:`FileCallGraph`.

    Returns an empty graph when ``tree_sitter_lua`` isn't installed
    or the file is unparseable.

    Lua shapes:

      * ``require('luci.model.uci')`` -> import
      * ``foo(...)`` -> chain ``["foo"]``
      * ``obj.foo(...)`` -> chain ``["obj", "foo"]`` (dot_index_expression)
      * ``obj:method(...)`` -> chain ``["obj", "method"]`` (method_index_expression)
      * ``a.b.c(...)`` -> chain ``["a", "b", "c"]`` (nested dot_index_expression)
      * ``dofile("x.lua")`` / ``loadfile("x.lua")`` -> import
      * ``pcall(func, ...)`` / ``xpcall(func, handler, ...)`` ->
        first/second argument is the real callee
      * ``loadstring(...)`` / ``load(...)`` -> ``INDIRECTION_EVAL``
    """
    tree = _ts_tree(content, "tree_sitter_lua", "Lua", _tree)
    if tree is None:
        return FileCallGraph(indirection={INDIRECTION_INCOMPLETE_PARSE})

    walker = _LuaCallGraph()
    walker.walk(tree.root_node)
    if tree.root_node.has_error:
        walker.graph.indirection.add(INDIRECTION_INCOMPLETE_PARSE)
    return walker.graph


class _LuaCallGraph:
    """Single-pass tree-sitter-lua walk."""

    _FUNC_CALL = "function_call"
    _FUNC_DECL = "function_declaration"
    _FUNC_DEF = "function_definition"
    _IDENT = "identifier"
    _DOT_INDEX = "dot_index_expression"
    _METHOD_INDEX = "method_index_expression"
    _ARGUMENTS = "arguments"
    _STRING = "string"
    _STRING_CONTENT = "string_content"

    _REQUIRE_NAMES: ClassVar[set[str]] = {"require", "dofile", "loadfile"}
    _EVAL_NAMES: ClassVar[set[str]] = {"loadstring", "load"}
    _PCALL_NAMES: ClassVar[set[str]] = {"pcall", "xpcall"}

    def __init__(self) -> None:
        self.graph = FileCallGraph()
        self._enclosing: list[str] = []
        self._value_scopes: list[set[str] | None] = []
        self._active_value_names = 0

    def walk(self, node) -> None:
        _drive_visit(self, node)

    def _visit(self, node):
        if node.type == self._FUNC_DECL:
            name = self._func_decl_name(node)
            if name:
                self._enclosing.append(name)
                try:
                    for c in node.children:
                        yield c
                finally:
                    self._enclosing.pop()
                return
            for c in node.children:
                yield c
            return

        if node.type == self._FUNC_DEF:
            # Anonymous function — try to resolve name from assignment.
            name = self._assigned_name(node) or "<anon>"
            self._enclosing.append(name)
            try:
                for c in node.children:
                    yield c
            finally:
                self._enclosing.pop()
            return

        if node.type == self._FUNC_CALL:
            self._handle_call(node)
            for c in node.children:
                yield c
            return

        for c in node.children:
            yield c

    def _func_decl_name(self, node) -> str | None:
        """Extract the name from a function_declaration node."""
        for c in node.children:
            if c.type == self._IDENT:
                return c.text.decode()
            if c.type == self._DOT_INDEX:
                return c.text.decode()
            if c.type == self._METHOD_INDEX:
                return c.text.decode().replace(":", ".")
        return None

    def _assigned_name(self, node) -> str | None:
        """Resolve the name of an anonymous function from its enclosing
        assignment (``local parse = function(s) ... end``)."""
        parent = node.parent
        if parent is not None and parent.type == "expression_list":
            parent = parent.parent
        if parent is None or parent.type != "assignment_statement":
            return None
        for child in parent.children:
            if child.type == "variable_list":
                for v in child.children:
                    if v.type == self._IDENT:
                        return v.text.decode()
                    if v.type == self._DOT_INDEX:
                        return v.text.decode()
                break
        return None

    def _handle_call(self, node) -> None:
        """Process a function_call node."""
        # The callee is the first child before the arguments node.
        callee = None
        args_node = None
        for c in node.children:
            if c.type == self._ARGUMENTS:
                args_node = c
                break
            if c.is_named:
                callee = c

        if callee is None:
            return

        chain = self._chain_from_node(callee)
        if not chain:
            return

        bare = chain[0] if len(chain) == 1 else None

        # require / dofile / loadfile → import.
        if bare in self._REQUIRE_NAMES and args_node is not None:
            self._extract_import(bare, args_node)

        # loadstring / load → eval indirection.
        if bare in self._EVAL_NAMES:
            self.graph.indirection.add(INDIRECTION_EVAL)

        # pcall(func, ...) / xpcall(func, handler, ...) — the first
        # non-string argument is the real callee.
        if bare in self._PCALL_NAMES and args_node is not None:
            self._handle_pcall(bare, args_node)

        self._record(node, chain)

    def _handle_pcall(self, _name: str, args_node) -> None:
        """For pcall/xpcall, record a call to the real callee argument."""
        real_args = [c for c in args_node.children if c.is_named]
        if not real_args:
            return
        # pcall: first arg is the callee.
        # xpcall: first arg is the callee, second is the error handler.
        callee_node = real_args[0]
        callee_chain = self._chain_from_node(callee_node)
        if callee_chain:
            self._record(callee_node, callee_chain)

    def _extract_import(self, func_name: str, args_node) -> None:
        """Extract import from require/dofile/loadfile arguments."""
        for c in args_node.children:
            if c.type == self._STRING:
                for sc in c.children:
                    if sc.type == self._STRING_CONTENT:
                        path = sc.text.decode()
                        if func_name == "require":
                            # ``require('luci.model.uci')`` — dot-separated
                            # module name. Bind the last component.
                            bound = path.split(".")[-1]
                        else:
                            # dofile / loadfile — file path. Bind basename
                            # sans extension.
                            bound = path.rsplit("/", 1)[-1]
                            bound = bound.removesuffix(".lua")
                        self.graph.imports[bound] = path
                        return

    def _chain_from_node(self, node) -> list[str]:
        """Build an attribute chain from a node."""
        if node.type == self._IDENT:
            return [node.text.decode()]
        if node.type == self._DOT_INDEX:
            parts: list[str] = []
            for c in node.children:
                if c.type == self._IDENT:
                    parts.append(c.text.decode())
                elif c.type == self._DOT_INDEX:
                    parts = self._chain_from_node(c) + parts
            return parts
        if node.type == self._METHOD_INDEX:
            parts = []
            for c in node.children:
                if c.type == self._IDENT:
                    parts.append(c.text.decode())
                elif c.type == self._DOT_INDEX:
                    parts = self._chain_from_node(c) + parts
            return parts
        return []

    def _record(self, node: Node, chain: list[str]) -> None:
        line = node.start_point[0] + 1
        caller = self._enclosing[-1] if self._enclosing else None
        self.graph.calls.append(
            CallSite(line=line, chain=chain, caller=caller),
        )

    @staticmethod
    def _first_child_of_type(node, types: tuple):
        for c in node.children:
            if c.type in types:
                return c
        return None


# ---------------------------------------------------------------------------
# Scala
# ---------------------------------------------------------------------------

def extract_call_graph_scala(
    content: str, *, _tree: Any = None,
) -> FileCallGraph:
    """Walk a Scala source string via tree-sitter-scala and return its
    :class:`FileCallGraph`.

    Returns an empty graph when ``tree_sitter_scala`` isn't installed
    or the file is unparseable.

    Scala shapes:

      * ``package a.b`` → ``package_name``
      * ``import a.b.C`` → import; ``import a.b._`` → wildcard flag
      * ``class C extends Base with T`` / ``object O`` / ``trait T``
        → ClassDef (bases from the extends_clause)
      * ``def m(...) = {...}`` → enclosing-function push + method
        registration on the innermost class/object/trait
      * ``f()`` → chain ``["f"]``; ``obj.m()`` → ``["obj", "m"]``;
        ``this.m()`` → receiver_class narrowing like Java
    """
    tree = _ts_tree(content, "tree_sitter_scala", "Scala", _tree)
    if tree is None:
        return _stamp_call_extraction(FileCallGraph(), content)

    walker = _ScalaCallGraph()
    walker.walk(tree.root_node)
    return _stamp_call_extraction(walker.graph, content, tree)


class _ScalaCallGraph:
    """Single-pass tree-sitter-scala walk (generator/iterative form)."""

    _CLASS_NODES = ("class_definition", "object_definition",
                    "trait_definition", "enum_definition")
    _FUNC_NODE = "function_definition"
    _CALL_NODE = "call_expression"
    _IDENT = "identifier"
    _TYPE_IDENT = "type_identifier"
    _FIELD_EXPR = "field_expression"
    _ARGS = "arguments"

    def __init__(self) -> None:
        self.graph = FileCallGraph()
        self._enclosing: list[str] = []
        self._class_stack: list[ClassDef] = []

    def walk(self, node) -> None:
        _drive_visit(self, node)

    def _visit(self, node: Node):
        t = node.type
        if t == "package_clause":
            pkg = next((c for c in node.children
                        if c.type == "package_identifier"), None)
            if pkg is not None:
                name = pkg.text.decode("utf-8", errors="replace").strip()  # type: ignore[union-attr]
                if name:
                    self.graph.package_name = name
            return

        if t == "import_declaration":
            self._visit_import(node)
            return

        if t in self._CLASS_NODES:
            name_node = next((c for c in node.children
                              if c.type == self._IDENT), None)
            if name_node is None:
                for child in node.children:
                    yield child
                return
            bases: list[str] = []
            ext = next((c for c in node.children
                        if c.type == "extends_clause"), None)
            if ext is not None:
                for sub in ext.children:
                    if sub.type == self._TYPE_IDENT:
                        bases.append(sub.text.decode("utf-8",  # type: ignore[union-attr]
                                                     errors="replace"))
                    elif sub.type == "generic_type":
                        ti = next((g for g in sub.children
                                   if g.type == self._TYPE_IDENT), None)
                        if ti is not None:
                            bases.append(ti.text.decode("utf-8",  # type: ignore[union-attr]
                                                        errors="replace"))
            cdef = ClassDef(
                name=name_node.text.decode("utf-8", errors="replace"),  # type: ignore[union-attr]
                line=node.start_point[0] + 1,
                bases=bases,
                nested=bool(self._class_stack) or bool(self._enclosing),
            )
            self.graph.classes.append(cdef)
            self._class_stack.append(cdef)
            try:
                for child in node.children:
                    yield child
            finally:
                self._class_stack.pop()
            return

        if t == self._FUNC_NODE:
            name_node = next((c for c in node.children
                              if c.type == self._IDENT), None)
            fn_name = (name_node.text.decode("utf-8", errors="replace")  # type: ignore[union-attr]
                       if name_node is not None else "<anon>")
            if self._class_stack and not self._enclosing:
                self._class_stack[-1].methods.append(
                    (fn_name, node.start_point[0] + 1),
                )
            self._enclosing.append(fn_name)
            try:
                for child in node.children:
                    yield child
            finally:
                self._enclosing.pop()
            return

        if t == self._CALL_NODE:
            self._visit_call(node)
            # Fall through — nested calls in the arg list still walked.

        for child in node.children:
            yield child

    def _visit_import(self, node) -> None:
        parts: list[str] = []
        wildcard = False
        # ``import com.foo.{Bar, Baz => B}`` — the standard Scala
        # multi-import form. The selector block is a
        # ``namespace_selectors`` child; ignoring it bound NEITHER
        # name and minted a phantom ``foo → com.foo`` binding
        # (parts[-1] was the last PATH segment).
        selectors: list[tuple[str, str]] = []  # (bound name, original)
        for c in node.children:
            if c.type == self._IDENT:
                parts.append(c.text.decode("utf-8", errors="replace"))
            elif c.type in ("namespace_wildcard", "wildcard"):
                wildcard = True
            elif c.type in ("namespace_selectors", "import_selectors"):
                for sel in c.children:
                    if sel.type == self._IDENT:
                        nm = sel.text.decode("utf-8", errors="replace")
                        selectors.append((nm, nm))
                    elif sel.type in ("arrow_renamed_identifier",
                                      "renamed_identifier"):
                        ids = [g for g in sel.children
                               if g.type == self._IDENT]
                        if len(ids) == 2:
                            selectors.append((
                                ids[1].text.decode("utf-8",
                                                   errors="replace"),
                                ids[0].text.decode("utf-8",
                                                   errors="replace"),
                            ))
                    elif sel.type in ("namespace_wildcard", "wildcard"):
                        wildcard = True
        if wildcard:
            self.graph.indirection.add(INDIRECTION_WILDCARD_IMPORT)
            return
        prefix = ".".join(parts)
        if selectors:
            for bound, original in selectors:
                if bound == "_":
                    continue  # ``Name => _`` hides the name
                self.graph.imports[bound] = (
                    f"{prefix}.{original}" if prefix else original
                )
            return
        if parts:
            self.graph.imports[parts[-1]] = prefix

    def _visit_call(self, node: Node) -> None:
        callee = next(
            (c for c in node.children if c.is_named
             and c.type != self._ARGS),
            None,
        )
        if callee is None:
            _record_unresolved_call(self.graph, node, self._enclosing[-1] if self._enclosing else None, "unsupported_expression")
            return
        chain = _flatten_dotted_chain(
            callee,
            ident_types=(self._IDENT,),
            binary_types=(self._FIELD_EXPR,),
        )
        if chain is None:
            _record_unresolved_call(self.graph, node, self._enclosing[-1] if self._enclosing else None, "complex_receiver")
            return
        caller = self._enclosing[-1] if self._enclosing else None
        receiver_class: str | None = None
        if self._class_stack and self._enclosing and (
            len(chain) == 1
            or (len(chain) == 2 and chain[0] == "this")
        ):
            receiver_class = self._class_stack[-1].name
        args = next((c for c in node.children if c.type == self._ARGS),
                    None)
        arg_idents = (
            [a.text.decode("utf-8", errors="replace")  # type: ignore[union-attr]
             for a in args.children if a.type == self._IDENT]
            if args is not None else []
        )
        self.graph.calls.append(CallSite(
            line=node.start_point[0] + 1,
            chain=chain,
            caller=caller,
            receiver_class=receiver_class,
            argument_identifiers=arg_idents,
        ))


def _flatten_dotted_chain(node, *, ident_types, binary_types,
                          this_types=(), member_wrapper=None,
                          max_len: int=32):
    """Flatten a left-recursive ``a.b.c`` receiver tree into
    ``["a", "b", "c"]``, iteratively (chains can be long in
    generated code; no recursion).

    ``binary_types`` are the dotted-access node types whose FIRST
    named child is the operand and whose LAST named child is the
    member name. ``member_wrapper`` unwraps one level when the
    grammar nests the member ident inside a suffix node (Swift's
    ``navigation_suffix``). ``this_types`` map to the literal chain
    segment ``"this"``/``"self"`` (the node's own text is used).
    Returns None when any link isn't a plain name — call results,
    subscripts, parenthesised expressions (matches the Java rule:
    no qualified name to match against).
    """
    rev: list[str] = []
    cur = node
    while True:
        if len(rev) > max_len:
            return None
        if cur.type in ident_types or cur.type in this_types:
            rev.append(cur.text.decode("utf-8", errors="replace"))
            break
        if cur.type in binary_types:
            named = [c for c in cur.children if c.is_named]
            if len(named) < 2:
                return None
            member = named[-1]
            if member_wrapper is not None and member.type == member_wrapper:
                inner = [c for c in member.children if c.is_named]
                if len(inner) != 1:
                    return None
                member = inner[0]
            if member.type not in ident_types:
                return None
            rev.append(member.text.decode("utf-8", errors="replace"))
            cur = named[0]
            continue
        return None
    rev.reverse()
    return rev


# ---------------------------------------------------------------------------
# Kotlin
# ---------------------------------------------------------------------------

def extract_call_graph_kotlin(
    content: str, *, _tree: Any = None,
) -> FileCallGraph:
    """Walk a Kotlin source string via tree-sitter-kotlin and return
    its :class:`FileCallGraph`.

    Returns an empty graph when ``tree_sitter_kotlin`` isn't installed
    or the file is unparseable.

    Kotlin shapes:

      * ``package a.b`` → ``package_name``
      * ``import a.b.C`` → import; ``import a.b.*`` → wildcard flag
      * ``class C(...) : Base(), I`` / ``object O`` → ClassDef (bases
        from the delegation_specifiers)
      * ``fun m(...) {...}`` / ``constructor(...) {...}`` →
        enclosing-function push + method registration
      * ``f()`` → chain ``["f"]``; ``obj.m()`` → ``["obj", "m"]``;
        ``this.m()`` → receiver_class narrowing like Java

    Grammar note (fwcd tree-sitter-kotlin): some single-line
    declarations parse under an ERROR wrapper while their children
    keep real node types — the walker descends ERROR nodes, so those
    declarations still contribute classes/functions/calls.
    """
    tree = _ts_tree(content, "tree_sitter_kotlin", "Kotlin", _tree)
    if tree is None:
        return _stamp_call_extraction(FileCallGraph(), content)

    walker = _KotlinCallGraph()
    walker.walk(tree.root_node)
    return _stamp_call_extraction(walker.graph, content, tree)


class _KotlinCallGraph:
    """Single-pass tree-sitter-kotlin walk (generator/iterative form)."""

    _CLASS_NODES = ("class_declaration", "object_declaration")
    _FUNC_NODE = "function_declaration"
    _CTOR_NODE = "secondary_constructor"
    _CALL_NODE = "call_expression"
    _IDENT = "identifier"
    _NAV_EXPR = "navigation_expression"
    _THIS_EXPR = "this_expression"
    _ARGS = "value_arguments"

    def __init__(self) -> None:
        self.graph = FileCallGraph()
        self._enclosing: list[str] = []
        self._class_stack: list[ClassDef] = []

    def walk(self, node) -> None:
        _drive_visit(self, node)

    def _visit(self, node: Node):
        t = node.type
        if t == "package_header":
            qi = next((c for c in node.children
                       if c.type == "qualified_identifier"), None)
            if qi is not None:
                pkg = qi.text.decode("utf-8", errors="replace").strip()  # type: ignore[union-attr]
                if pkg:
                    self.graph.package_name = pkg
            return

        if t == "import":
            self._visit_import(node)
            return

        if t in self._CLASS_NODES:
            name_node = next((c for c in node.children
                              if c.type == self._IDENT), None)
            if name_node is None:
                yield from node.children
                return
            cdef = ClassDef(
                name=name_node.text.decode("utf-8", errors="replace"),  # type: ignore[union-attr]
                line=node.start_point[0] + 1,
                bases=self._delegation_bases(node),
                nested=bool(self._class_stack) or bool(self._enclosing),
            )
            self.graph.classes.append(cdef)
            self._class_stack.append(cdef)
            try:
                yield from node.children
            finally:
                self._class_stack.pop()
            return

        if t in (self._FUNC_NODE, self._CTOR_NODE):
            if t == self._CTOR_NODE:
                fn_name = "constructor"
            else:
                name_node = next((c for c in node.children
                                  if c.type == self._IDENT), None)
                fn_name = (
                    name_node.text.decode("utf-8", errors="replace")  # type: ignore[union-attr]
                    if name_node is not None else "<anon>"
                )
            if self._class_stack and not self._enclosing:
                self._class_stack[-1].methods.append(
                    (fn_name, node.start_point[0] + 1),
                )
            self._enclosing.append(fn_name)
            try:
                yield from node.children
            finally:
                self._enclosing.pop()
            return

        if t == self._CALL_NODE:
            self._visit_call(node)
            # Fall through — nested calls in the arg list still walked.

        yield from node.children

    def _delegation_bases(self, node) -> list[str]:
        """``: Base(), I`` — delegation_specifiers wrap either a
        constructor_invocation (superclass call) or a bare user_type
        (interface)."""
        bases: list[str] = []
        specs = next((c for c in node.children
                      if c.type == "delegation_specifiers"), None)
        if specs is None:
            return bases
        for spec in specs.children:
            if spec.type != "delegation_specifier":
                continue
            target = spec
            ci = next((c for c in spec.children
                       if c.type == "constructor_invocation"), None)
            if ci is not None:
                target = ci
            ut = next((c for c in target.children
                       if c.type == "user_type"), None)
            if ut is None:
                continue
            idents = [c.text.decode("utf-8", errors="replace")
                      for c in ut.children if c.type == self._IDENT]
            if idents:
                bases.append(idents[-1])
        return bases

    def _visit_import(self, node) -> None:
        wildcard = any(c.type == "*" for c in node.children)
        qi = next((c for c in node.children
                   if c.type == "qualified_identifier"), None)
        if wildcard:
            self.graph.indirection.add(INDIRECTION_WILDCARD_IMPORT)
            return
        if qi is None:
            return
        parts = [c.text.decode("utf-8", errors="replace")
                 for c in qi.children if c.type == self._IDENT]
        if parts:
            self.graph.imports[parts[-1]] = ".".join(parts)

    def _visit_call(self, node: Node) -> None:
        callee = next(
            (c for c in node.children
             if c.is_named and c.type not in (self._ARGS,
                                              "annotated_lambda",
                                              "lambda_literal")),
            None,
        )
        if callee is None:
            _record_unresolved_call(self.graph, node, self._enclosing[-1] if self._enclosing else None, "unsupported_expression")
            return
        chain = _flatten_dotted_chain(
            callee,
            ident_types=(self._IDENT,),
            binary_types=(self._NAV_EXPR,),
            this_types=(self._THIS_EXPR,),
        )
        if chain is None:
            _record_unresolved_call(self.graph, node, self._enclosing[-1] if self._enclosing else None, "complex_receiver")
            return
        caller = self._enclosing[-1] if self._enclosing else None
        receiver_class: str | None = None
        if self._class_stack and self._enclosing and (
            len(chain) == 1
            or (len(chain) == 2 and chain[0] == "this")
        ):
            receiver_class = self._class_stack[-1].name
        args = next((c for c in node.children if c.type == self._ARGS),
                    None)
        arg_idents: list[str] = []
        if args is not None:
            for a in args.children:
                if a.type == "value_argument":
                    named = [g for g in a.children if g.is_named]
                    if len(named) == 1 and named[0].type == self._IDENT:
                        arg_idents.append(
                            named[0].text.decode("utf-8", errors="replace"),  # type: ignore[union-attr]
                        )
        self.graph.calls.append(CallSite(
            line=node.start_point[0] + 1,
            chain=chain,
            caller=caller,
            receiver_class=receiver_class,
            argument_identifiers=arg_idents,
        ))


# ---------------------------------------------------------------------------
# Swift
# ---------------------------------------------------------------------------

def extract_call_graph_swift(
    content: str, *, _tree: Any = None,
) -> FileCallGraph:
    """Walk a Swift source string via tree-sitter-swift and return its
    :class:`FileCallGraph`.

    Returns an empty graph when ``tree_sitter_swift`` isn't installed
    or the file is unparseable.

    Swift shapes:

      * ``import Foundation`` → import
      * ``class C: Base, P`` / ``struct S`` / ``enum E`` →
        class_declaration (one node type; keyword child differs);
        ``protocol P`` → protocol_declaration. Bases from the
        inheritance_specifiers.
      * ``extension C { ... }`` → methods bind to the extended type
        (same convention as Rust ``impl``: reuse the already-recorded
        ClassDef when the type was declared in this file, else
        synthesise one so cross-file method matching still works).
      * ``func m() {...}`` / ``init`` / ``deinit`` →
        enclosing-function push + method registration
      * ``f()`` → chain ``["f"]``; ``obj.m()`` → ``["obj", "m"]``;
        ``self.m()`` → receiver_class narrowing like Rust
    """
    tree = _ts_tree(content, "tree_sitter_swift", "Swift", _tree)
    if tree is None:
        return _stamp_call_extraction(FileCallGraph(), content)

    walker = _SwiftCallGraph()
    walker.walk(tree.root_node)
    return _stamp_call_extraction(walker.graph, content, tree)


class _SwiftCallGraph:
    """Single-pass tree-sitter-swift walk (generator/iterative form)."""

    _CLASS_NODE = "class_declaration"
    _PROTOCOL_NODE = "protocol_declaration"
    _FUNC_NODES = ("function_declaration", "init_declaration",
                   "deinit_declaration")
    _PROTOCOL_FUNC = "protocol_function_declaration"
    _CALL_NODE = "call_expression"
    _IDENT = "simple_identifier"
    _TYPE_IDENT = "type_identifier"
    _NAV_EXPR = "navigation_expression"
    _SELF_EXPR = "self_expression"
    _CALL_SUFFIX = "call_suffix"
    _ARGS = "value_arguments"

    def __init__(self) -> None:
        self.graph = FileCallGraph()
        self._enclosing: list[str] = []
        self._class_stack: list[ClassDef] = []

    def walk(self, node) -> None:
        _drive_visit(self, node)

    def _visit(self, node: Node):
        t = node.type
        if t == "import_declaration":
            ident = next((c for c in node.children
                          if c.type == "identifier"), None)
            if ident is not None:
                name = ident.text.decode("utf-8", errors="replace").strip()  # type: ignore[union-attr]
                if name:
                    self.graph.imports[name.split(".")[-1]] = name
            return

        if t in (self._CLASS_NODE, self._PROTOCOL_NODE):
            yield from self._visit_type_decl(node)
            return

        if t in self._FUNC_NODES:
            if t == "init_declaration":
                fn_name = "init"
            elif t == "deinit_declaration":
                fn_name = "deinit"
            else:
                name_node = next((c for c in node.children
                                  if c.type == self._IDENT), None)
                fn_name = (
                    name_node.text.decode("utf-8", errors="replace")  # type: ignore[union-attr]
                    if name_node is not None else "<anon>"
                )
            if self._class_stack and not self._enclosing:
                self._class_stack[-1].methods.append(
                    (fn_name, node.start_point[0] + 1),
                )
            self._enclosing.append(fn_name)
            try:
                yield from node.children
            finally:
                self._enclosing.pop()
            return

        if t == self._PROTOCOL_FUNC:
            # Requirement signature (no body) — register as a method of
            # the protocol so conformance dispatch has candidates, like
            # Rust trait signatures.
            name_node = next((c for c in node.children
                              if c.type == self._IDENT), None)
            if name_node is not None and self._class_stack:
                self._class_stack[-1].methods.append(
                    (name_node.text.decode("utf-8", errors="replace"),  # type: ignore[union-attr]
                     node.start_point[0] + 1),
                )
            return

        if t == self._CALL_NODE:
            self._visit_call(node)
            # Fall through — nested calls in the arg list still walked.

        yield from node.children

    def _visit_type_decl(self, node: Node):
        """class / struct / enum / extension / protocol declarations —
        one generator handling name resolution, base capture, and the
        extension→existing-ClassDef rebinding."""
        name: str | None = None
        is_extension = any(c.type == "extension" for c in node.children)
        ti = next((c for c in node.children
                   if c.type == self._TYPE_IDENT), None)
        if ti is not None:
            name = ti.text.decode("utf-8", errors="replace")  # type: ignore[union-attr]
        else:
            # ``extension C`` wraps the target in user_type.
            ut = next((c for c in node.children
                       if c.type == "user_type"), None)
            if ut is not None:
                inner = next((g for g in ut.children
                              if g.type == self._TYPE_IDENT), None)
                if inner is not None:
                    name = inner.text.decode("utf-8", errors="replace")  # type: ignore[union-attr]
        if name is None:
            yield from node.children
            return

        bases: list[str] = []
        for c in node.children:
            if c.type == "inheritance_specifier":
                ut = next((g for g in c.children
                           if g.type == "user_type"), None)
                if ut is not None:
                    inner = next((g for g in ut.children
                                  if g.type == self._TYPE_IDENT), None)
                    if inner is not None:
                        bases.append(
                            inner.text.decode("utf-8", errors="replace"),  # type: ignore[union-attr]
                        )

        cdef: ClassDef | None = None
        if is_extension:
            cdef = next(
                (c for c in self.graph.classes if c.name == name), None,
            )
            if cdef is not None:
                for b in bases:
                    if b not in cdef.bases:
                        cdef.bases.append(b)
        if cdef is None:
            cdef = ClassDef(
                name=name,
                line=node.start_point[0] + 1,
                bases=bases,
                nested=bool(self._class_stack) or bool(self._enclosing),
            )
            self.graph.classes.append(cdef)
        self._class_stack.append(cdef)
        try:
            yield from node.children
        finally:
            self._class_stack.pop()

    def _visit_call(self, node: Node) -> None:
        callee = next(
            (c for c in node.children
             if c.is_named and c.type != self._CALL_SUFFIX),
            None,
        )
        if callee is None:
            _record_unresolved_call(self.graph, node, self._enclosing[-1] if self._enclosing else None, "unsupported_expression")
            return
        chain = _flatten_dotted_chain(
            callee,
            ident_types=(self._IDENT,),
            binary_types=(self._NAV_EXPR,),
            this_types=(self._SELF_EXPR,),
            member_wrapper="navigation_suffix",
        )
        if chain is None:
            _record_unresolved_call(self.graph, node, self._enclosing[-1] if self._enclosing else None, "complex_receiver")
            return
        caller = self._enclosing[-1] if self._enclosing else None
        receiver_class: str | None = None
        if self._class_stack and self._enclosing and (
            len(chain) == 1
            or (len(chain) == 2 and chain[0] == "self")
        ):
            receiver_class = self._class_stack[-1].name
        arg_idents: list[str] = []
        suffix = next((c for c in node.children
                       if c.type == self._CALL_SUFFIX), None)
        if suffix is not None:
            args = next((c for c in suffix.children
                         if c.type == self._ARGS), None)
            if args is not None:
                for a in args.children:
                    if a.type == "value_argument":
                        named = [g for g in a.children if g.is_named]
                        if (len(named) == 1
                                and named[0].type == self._IDENT):
                            arg_idents.append(
                                named[0].text.decode(  # type: ignore[union-attr]
                                    "utf-8", errors="replace",
                                ),
                            )
        self.graph.calls.append(CallSite(
            line=node.start_point[0] + 1,
            chain=chain,
            caller=caller,
            receiver_class=receiver_class,
            argument_identifiers=arg_idents,
        ))


# ---------------------------------------------------------------------------
# Project-level loader
# ---------------------------------------------------------------------------

#: Extension → (language label, extractor kwargs) for the loader below.

_LOADER_SKIP_DIRS = frozenset({
    ".git", "node_modules", "__pycache__", ".tox", ".venv", "venv",
    "vendor", "third_party", "build", "dist", "out", ".out",
})


def _extractor_for(ext: str):
    """Use canonical language detection, then the graph's explicit aliases."""
    from core.inventory.languages import detect_language
    return _extractor_for_language(detect_language("source" + ext))


#: Checklist language label → (extractor suffix, kwargs) when they differ.
_LANG_TO_EXTRACTOR: dict[str, tuple[str, dict[str, Any]]] = {
    "typescript": ("javascript", {"language": "typescript"}),
    "tsx": ("javascript", {"language": "tsx"}),
    "c_sharp": ("csharp", {}),
}


def _extractor_for_language(language: str | None,
                            kwargs: dict[str, Any] | None = None):
    """Extractor callable for a checklist language label, or None."""
    if not language:
        return None
    if kwargs is None:
        language, kwargs = _LANG_TO_EXTRACTOR.get(language, (language, {}))
    fn = globals().get(f"extract_call_graph_{language}")
    if fn is None:
        return None
    if kwargs:
        import functools

        return functools.partial(fn, **kwargs)
    return fn


#: Default per-file size gate for :func:`load_call_graphs` — larger
#: sources are skipped, not parsed. Shared with the audit prep cache's
#: input fingerprint so both sides agree on which bytes can matter.
#: Both directions: RAISING it admits generated/amalgamated monsters
#: (a single sqlite3.c-shaped file costs seconds of regex parsing and
#: can dominate the retained-byte budget alone — file size is
#: target-derived, so a hostile tree must not buy unbounded parse
#: time). LOWERING it drops cross-function context for exactly the
#: big, central files where it matters most. When the gate binds,
#: :func:`load_call_graphs` counts the oversize skips and discloses
#: them with a warning — the gate may bind, but never silently.
CALL_GRAPH_MAX_FILE_BYTES = 1_500_000

#: Default cumulative retained-byte budget for
#: :func:`load_call_graphs` — bounds the ESTIMATED in-memory size of
#: the whole returned mapping (:func:`estimate_call_graph_bytes`),
#: which the orchestrator caches for the entire run. ``max_bytes``
#: gates INPUT per file only; retained OUTPUT is what this bounds — a
#: call-dense file at the input gate measures ~53 MiB retained alone
#: (a denser shape was measured retaining ~71 MB), so density, not
#: file count, is the exhaustion vector. Both directions, in the
#: units the budget actually meters (estimated bytes): LOWER drops
#: cross-function context on honestly dense trees — a kernel-scale
#: 20,000-file checklist at the measured kernel average (~15 KiB
#: retained/file) needs ~300 MiB, and a python-heavy tree at this
#: repo's own measured density (~42 KiB/file estimated over core/,
#: deep ~36 KiB) needs ~820 MiB at the checklist ceiling; both must
#: fit. HIGHER only admits degenerate density (1 GiB already
#: tolerates ~18 input-cap call-dense monsters at ~57 MiB estimated
#: each before stopping) while the mapping sits in the orchestrator's
#: module-level cache for the whole run beside everything else it
#: holds.
CALL_GRAPH_MAX_TOTAL_BYTES = 1024 * 1024 * 1024


# Retained-size estimation constants, measured on 64-bit CPython
# (3.14) by comparing the estimate against a dedup-aware deep
# ``sys.getsizeof`` walk of extracted graphs. Fixture ratios
# (estimate / measured): minimal-call pathological 1.03, kernel-shaped
# C 0.87, ordinary python 1.01, chain-dense 1.21, PHP include-heavy
# 1.25, long-caller-name shapes (380/1000/4000 chars) 1.00, astral
# (UCS-4) caller 1.00, astral chain 1.86, decorator flood 1.04, ctor
# flood 0.97, string-ref flood 1.00, this repo's own core/ tree
# 1.16 — a budget gate needs "right order of magnitude, cheap, mildly
# conservative", not pympler. String charges go through
# ``sys.getsizeof`` so wide (UCS-2/UCS-4) identifiers are charged
# their real bytes, with a small share discount because extracted
# names repeat heavily within a file (dedup in the measured
# baseline); container/instance costs fold the slots object, list
# headers, and the per-entry int objects together.
_EST_STR_SHARE_DISCOUNT = 21   # portion of the str header assumed shared
_EST_STR_FLOOR = 8             # never below one pointer per reference
_EST_CALL_SITE_BYTES = 230     # CallSite + two list headers + line int
_EST_ENTRY_BYTES = 130         # small tuple/dict-entry shaped records
_EST_RECORD_BYTES = 190        # slots record instances (ClassDef, ...)
_EST_GRAPH_BASE_BYTES = 900    # Includes unresolved-event list/dict capacity conservatively
#: Base charge for one :class:`CallArgumentFacts` before per-fact
#: charges — the measured deep size of an EMPTY instance (96 B slots
#: object + 28 B int + 3 x 56 B empty lists + 4 x 64 B empty dicts =
#: 548 B on 64-bit CPython 3.14). Both directions: LOWER re-opens the
#: decorator-flood under-charge (``@d()`` repeated allocates one
#: empty-ish facts object per decorator — the only uncapped carrier;
#: a 200 B base measured est/deep 0.63, ~1.6x budget overshoot);
#: HIGHER over-charges every constructed-object and string-ref
#: record too (both capped, so drift is bounded) and pushes honest
#: decorator/ctor-heavy trees toward tripping the budget early.
_EST_ARG_FACTS_BASE = 548


def _est_strs(seq: "Iterable[str]") -> int:
    getsizeof = sys.getsizeof
    return sum(
        max(getsizeof(s) - _EST_STR_SHARE_DISCOUNT, _EST_STR_FLOOR)
        for s in seq
    )


def _est_arg_facts(a: CallArgumentFacts) -> int:
    getsizeof = sys.getsizeof
    total = _EST_ARG_FACTS_BASE
    total += sum(30 + getsizeof(s) for _, s in a.string_args)
    for _, ch in a.ref_args:
        total += 60 + _est_strs(ch)
    for _, ch in a.call_ref_args:
        total += 60 + _est_strs(ch)
    for k, v in a.kw_strings.items():
        total += 60 + getsizeof(k) + getsizeof(v)
    for k, vs in a.kw_string_lists.items():
        total += 60 + getsizeof(k) + 64 + _est_strs(vs)
    for k, ch in a.kw_refs.items():
        total += 60 + getsizeof(k) + 64 + _est_strs(ch)
    for k, ch in a.kw_call_refs.items():
        total += 60 + getsizeof(k) + 64 + _est_strs(ch)
    return total


def _est_symbol_payload(values: "Iterable[object]", seen: set[int] | None = None) -> int:
    """Charge retained literal metadata, byte-aware and identity-deduplicated.

    Only exact builtin containers/leaves occur in parser-owned symbol records.
    Unknown objects cannot buy an unmetered payload or invoke __sizeof__.
    The worklist and seen set are temporary estimator storage, not retained
    graph output, and do not enter the returned charge.
    """
    if seen is None:
        seen = set()
    pending = list(values)
    total = 0
    while pending:
        value = pending.pop()
        kind = type(value)
        primitive = (kind is str or kind is bytes or kind is int or kind is bool
                     or kind is float or kind is type(None))
        container = (kind is list or kind is tuple or kind is dict
                     or kind is set or kind is frozenset)
        if not primitive and not container:
            raise TypeError("Unsupported nonliteral symbol metadata")
        identity = id(value)
        if identity in seen:
            continue
        seen.add(identity)
        total += sys.getsizeof(value)
        if type(value) is dict:
            for key, item in value.items():
                pending.append(key)
                pending.append(item)
        elif type(value) is list or type(value) is tuple or type(value) is set or type(value) is frozenset:
            pending.extend(value)
    return total


def _est_call_sites(sites: "Iterable[CallSite]") -> int:
    """Charge one run of :class:`CallSite` records.

    ``caller`` / ``receiver_class`` / ``receiver_type`` are charged
    byte-aware (``sys.getsizeof`` — UCS-kind aware): the caller is
    the enclosing function name, arbitrarily long and distinct per
    function, so leaving it uncharged lets a long-name shape defeat
    the budget. Extractors bind the SAME string object to every site
    of one function and sites arrive in file order, so an
    adjacent-identity check amortizes the shared object to one
    charge per run — matching the dedup-aware measurement baseline;
    non-adjacent repeats over-charge, the conservative direction.
    """
    getsizeof = sys.getsizeof
    total = 0
    prev_caller = None
    prev_recv_class = None
    prev_recv_type = None
    symbol_seen: set[int] = set()
    prev_recv_parameter = None
    for c in sites:
        base = _EST_CALL_SITE_BYTES + 16
        strings = _est_strs(c.chain) + _est_strs(c.argument_identifiers)
        if c.receiver_parameter is not None:
            # Fresh receiver proofs own additional storage. Charge their
            # shallow skeleton and strings without the legacy share discount.
            base = max(base, getsizeof(c) + getsizeof(c.chain)
                       + getsizeof(c.argument_identifiers) + getsizeof(c.line))
            strings = (sum(getsizeof(s) for s in c.chain)
                       + sum(getsizeof(s) for s in c.argument_identifiers))
        total += base + strings
        # Seven new slots exist even when a language has no symbol records.
        # Leaf/header memory is measured separately, without counting the
        # temporary argument tuple as retained graph storage.
        total += 9 * 8 + _est_symbol_payload((
            c.start_byte, c.end_byte, c.scope_id, c.caller_definition_id,
            c.lookup_complete, c.absolute, c.lookup_mode,
            c.caller_status, c.callee_status), symbol_seen)
        total += 8 + _est_symbol_payload(c.go_local_function_target, symbol_seen)
        caller = c.caller
        if caller is not None and caller is not prev_caller:
            total += getsizeof(caller)
        prev_caller = caller
        rc = c.receiver_class
        if rc is not None and rc is not prev_recv_class:
            total += getsizeof(rc)
        prev_recv_class = rc
        rt = c.receiver_type
        if rt is not None and rt is not prev_recv_type:
            total += getsizeof(rt)
        prev_recv_type = rt
        rp = c.receiver_parameter
        if rp is not None and rp is not prev_recv_parameter:
            total += getsizeof(rp)
        prev_recv_parameter = rp
    return total


def estimate_call_graph_bytes(graph: FileCallGraph) -> int:
    """Cheap retained-size estimate for one :class:`FileCallGraph`.

    Structural walk over the dataclass fields with measured per-object
    constants (see above) — O(graph), no allocation, no reflection.
    Every string is charged byte-aware through ``sys.getsizeof``
    (wide-build/UCS-4 identifiers cost their real bytes), and the
    per-site name fields (``caller``/``receiver_class``/
    ``receiver_type``) are charged with adjacent-share amortization
    (see :func:`_est_call_sites`). Validated within 2x of a
    dedup-aware deep ``sys.getsizeof`` on pathological, normal,
    long-caller-name, and astral-identifier fixtures; the deliberate
    bias is mildly conservative (overestimate trips the budget early,
    the safe direction for a memory guard).
    """
    getsizeof = sys.getsizeof
    if not _function_alias_payload_is_valid(graph.function_aliases):
        # Invalid/over-budget direct carriers must trip retention limits without
        # walking an unbounded payload. Decoding already refuses the map.
        return sys.maxsize
    total = _EST_GRAPH_BASE_BYTES
    total += 8 + getsizeof(graph.function_aliases)  # keyword-only slot and retained map
    total += _est_symbol_payload((graph.scopes, graph.definitions, graph.excluded_regions))
    # Additional quality/generalized-loss fields coexist with the original Go API.
    total += 7 * 8 + _est_symbol_payload((
        graph.graph_quality_schema, graph.quality_losses,
        graph.unresolved_call_schema, graph.unresolved_call_observations,
        graph.unresolved_calls_omitted, graph.unresolved_parse_incomplete,
        graph.unresolved_source_sha256))
    for k, v in graph.imports.items():
        total += 60 + getsizeof(k) + getsizeof(v)
    if graph.python_private_methods is not None:
        total += getsizeof(graph.python_private_methods)
        for row in graph.python_private_methods:
            total += getsizeof(row) + sum(getsizeof(k) + getsizeof(v) for k, v in row.items())
    if graph.python_definitions is not None:
        total += getsizeof(graph.python_definitions)
        for row in graph.python_definitions:
            total += getsizeof(row) + sum(getsizeof(k) + getsizeof(v)
                                         for k, v in row.items())
            for site in row["calls"]:
                total += (getsizeof(site) + getsizeof(site["line"])
                          + getsizeof(site["chain"]) + _est_strs(site["chain"]))
    total += _est_call_sites(graph.calls)
    total += 24 + getsizeof(graph.scoped_import_calls)
    if graph.scoped_import_receipt is not None:
        total += _EST_RECORD_BYTES + getsizeof(graph.scoped_import_receipt)
        if "copy_count" in graph.scoped_import_receipt:
            total += getsizeof("copy_count") + getsizeof(graph.scoped_import_receipt["copy_count"])
    for site in graph.scoped_import_calls:
        if "binding_kind" in site:
            total += getsizeof("binding_kind") + getsizeof(site["binding_kind"])
        total += (getsizeof(site) + getsizeof(site["chain"])
                  + getsizeof(site["call_index"]) + getsizeof(site["line"])
                  + _est_strs(site["chain"]) + getsizeof(site["import_target"])
                  + (getsizeof(site["caller"]) if site["caller"] else 0))
    total += _est_call_sites(graph.subscript_calls)
    for s in graph.indirection:
        total += 20 + getsizeof(s)
    for call in graph.unresolved_calls:
        total += (_EST_CALL_SITE_BYTES + _est_strs(call.chain) + _est_strs(call.reasons)
                  + (getsizeof(call.caller) if call.caller is not None else 0))
    for s in graph.getattr_targets:
        total += 20 + getsizeof(s)
    for cls_def in graph.classes:
        total += (_EST_RECORD_BYTES + getsizeof(cls_def.name)
                  + _est_strs(cls_def.bases)
                  + sum(80 + getsizeof(m[0]) for m in cls_def.methods))
    for d in graph.decorated_functions:
        total += _EST_RECORD_BYTES + getsizeof(d.name)
        total += sum(64 + _est_strs(ch) for ch in d.decorators)
        total += sum(8 if a is None else _est_arg_facts(a)
                     for a in d.decorator_args)
    for ri in graph.relative_imports:
        total += (_EST_ENTRY_BYTES + getsizeof(ri[1])
                  + getsizeof(ri[2])
                  + (getsizeof(ri[3]) if ri[3] else 0))
    if _function_alias_payload_is_valid(graph.function_aliases):
        for name, target in graph.function_aliases.items():
            total += (_EST_ENTRY_BYTES + getsizeof(name) + getsizeof(target)
                      + len(name.encode("utf-8")) + len(target.encode("utf-8")))
    for name, chains in graph.dispatch_tables.items():
        total += (_EST_ENTRY_BYTES + getsizeof(name)
                  + sum(64 + _est_strs(ch) for ch in chains))
    for t in graph.getattr_calls:
        total += (_EST_ENTRY_BYTES
                  + (getsizeof(t[1]) if t[1] else 0)
                  + (getsizeof(t[2]) if t[2] else 0))
    for name, co in graph.constructed_objects.items():
        total += (_EST_RECORD_BYTES + getsizeof(name)
                  + _est_strs(co.chain) + _est_arg_facts(co.args))
    for src in graph.string_ref_calls:
        total += (_EST_RECORD_BYTES + _est_strs(src.chain)
                  + _est_arg_facts(src.args))
        if src.caller is not None:
            total += getsizeof(src.caller)
    for e in graph.includes:
        total += (_EST_RECORD_BYTES + 70 + getsizeof(e.keyword)
                  + getsizeof(e.raw) + getsizeof(e.shape)
                  + getsizeof(e.span_hash)
                  + _est_strs(e.candidates)
                  + sum(getsizeof(x) for x in (
                      e.const_name, e.literal_tail, e.literal_stem,
                      e.target, e.enclosing_function) if x))
    for de in graph.defines:
        total += (_EST_RECORD_BYTES + getsizeof(de.name)
                  + (getsizeof(de.value) if de.value else 0)
                  + (getsizeof(de.raw_value) if de.raw_value else 0))
    if graph.package_name:
        total += 20 + getsizeof(graph.package_name)
    if graph.direct_access_guard:
        total += 300
    return total


def iter_call_graph_candidates(
    target_path: Any,
    checklist: dict[str, Any] | None = None,
) -> list[tuple[str, Any, str | None]]:
    """Candidate files a :func:`load_call_graphs` build would read.

    Returns ``(relative path, absolute path, checklist language or
    None)`` tuples in extraction order. Shared between the build and
    the audit prep cache's input fingerprint
    (:func:`core.audit.detector_cache.call_graph_inputs_fingerprint`)
    so the two can never drift over which bytes matter.
    """
    from pathlib import Path

    root = Path(target_path)
    candidates: list[tuple[str, Any, str | None]] = []

    if checklist is not None:
        for file_info in checklist.get("files", []) or []:
            rel = file_info.get("path", "")
            if not rel:
                continue
            # Run artifacts are data, not authority: an absolute or
            # parent-escaping path in a checklist would read
            # out-of-tree content into extraction (Path join with an
            # absolute rhs REPLACES root). The builder's own scope
            # handling hard-errors on the same shape; the loader skips
            # and keeps going (best-effort surface).
            rel_p = Path(rel)
            if rel_p.is_absolute() or ".." in rel_p.parts:
                logger.warning(
                    "call-graph load: skipping non-relative checklist "
                    "path %r", rel)
                continue
            candidates.append(
                (rel, root / rel, file_info.get("language")))
    else:
        import os as _os

        for dirpath, dirnames, filenames in _os.walk(root):
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in _LOADER_SKIP_DIRS
                and not (Path(dirpath) / d).is_symlink()
            )
            for fname in sorted(filenames):
                p = Path(dirpath) / fname
                hint = None
                extractor = _extractor_for(p.suffix)
                if extractor is None and not p.suffix:
                    from core.inventory.languages import detect_language_from_shebang
                    hint = detect_language_from_shebang(str(p))
                    extractor = _extractor_for_language(hint)
                if extractor is not None:
                    candidates.append(
                        (p.relative_to(root).as_posix(), p, hint))
    return candidates


# Checklist-mode file-cap ceiling. Both directions: LOWER re-creates
# the kernel-scale truncation this exists to fix (a 6,002-file scoped
# checklist ran cross-function detectors on a third of its files —
# measured cost of the full set: ~8 ms and ~15 KiB per kernel file,
# i.e. ~49 s wall / ~87 MiB retained, once per run and cached);
# HIGHER widens the retained-mapping exposure — ~300 MiB at this
# ceiling on the MEASURED KERNEL AVERAGE (~15 KiB/file), which is an
# extrapolation, not a bound: max_bytes gates INPUT size only, and a
# pathological call-dense file near the input gate was measured
# retaining ~71 MB alone. The mapping lives in the orchestrator's
# module-level cache for the whole run. Checklist mode only: the
# checklist already bounds candidates to the run's own reviewed
# inventory, so the ceiling is a memory guard, not a work bound; the
# bare tree walk keeps the conservative 2000 default (an unbounded
# monorepo walk earns no such trust).
_CHECKLIST_MAX_FILES = 20_000


def _derive_max_files(checklist: "dict[str, Any] | None") -> int:
    """Default file cap: the checklist's own file count up to the
    checklist-mode ceiling (candidates never exceed the checklist, so
    below the ceiling the whole checklist is covered); 2000 for a
    bare tree walk."""
    if checklist is None:
        return 2000
    n_files = len(checklist.get("files") or [])
    return min(max(n_files, 2000), _CHECKLIST_MAX_FILES)


def load_call_graphs(
    target_path: Any,
    checklist: dict[str, Any] | None = None,
    *,
    max_files: int | None = None,
    max_bytes: int = CALL_GRAPH_MAX_FILE_BYTES,
    max_total_bytes: int = CALL_GRAPH_MAX_TOTAL_BYTES,
) -> dict[str, FileCallGraph]:
    """Extract per-file call graphs for a target tree.

    Consumers (:class:`core.iris.bypass.CompositionalAnalyzer`, the
    audit orchestrator's structural detectors) want a
    ``{relative_path: FileCallGraph}`` mapping keyed the same way the
    checklist / findings key files.

    Args:
        target_path: Root of the target codebase.
        checklist: Parsed ``checklist.json`` (``{"files": [{"path":
            ...}]}``).  When given, only its files are extracted —
            keys are the checklist paths verbatim.  When None, the
            tree is walked (common exclusions pruned) and keys are
            POSIX relative paths.
        max_files: Cap on extracted files (checklist order / walk
            order wins; the rest are skipped with a log line). None —
            the default — derives the cap: 2000 for a bare tree walk,
            the checklist's own file count up to
            ``_CHECKLIST_MAX_FILES`` when a checklist bounds the
            candidates. An explicit int is honoured verbatim.
        max_bytes: Per-file size cap — larger sources are skipped.
        max_total_bytes: Cumulative retained-byte budget over the
            ESTIMATED in-memory size of the returned mapping
            (:func:`estimate_call_graph_bytes`). ``max_bytes`` gates
            input per file only; this bounds the retained output.
            On exceed, retention stops (already-retained graphs are
            never dropped; later candidates are skipped and counted)
            and one warning names the top-offender file. A single
            graph estimated larger than the whole budget is refused
            and extraction continues — dropping only the monster
            keeps cross-function context alive for the small files
            behind it. An explicit int is honoured verbatim.

    Returns:
        Mapping of file path → :class:`FileCallGraph`.  Files that
        fail to read or parse are skipped (extraction is best-effort
        by design); an empty dict when nothing was extractable.
    """
    derived = max_files is None
    if derived:
        max_files = _derive_max_files(checklist)
    candidates = iter_call_graph_candidates(target_path, checklist)

    graphs: dict[str, FileCallGraph] = {}
    skipped = 0
    retained_bytes = 0
    budget_exhausted = False
    budget_skipped = 0
    oversize_skipped = 0
    oversize_example: str | None = None
    top_offender: tuple[str, int] | None = None
    for rel, path, decl_language in candidates:
        if len(graphs) >= max_files:  # type: ignore[operator]
            skipped += 1
            continue
        if budget_exhausted:
            # Sticky stop: once the cumulative budget is hit, later
            # candidates are counted without being parsed — retention
            # order stays checklist/walk order (predictable), and the
            # parse work for graphs we would discard is not spent.
            budget_skipped += 1
            continue
        # The checklist's language field is content-refined by the
        # inventory builder (a C++-marker .h routes to cpp, .inc
        # fragments to php/asm/c) — honour it first; pure-suffix
        # dispatch is the checklist-less fallback.
        extractor = _extractor_for_language(decl_language)
        if extractor is None and _extractor_for(path.suffix) is None:
            continue
        try:
            if path.stat().st_size > max_bytes:
                oversize_skipped += 1
                if oversize_example is None:
                    oversize_example = rel
                continue
            got = read_bytes_capped(path, max_bytes)
            if got is None:
                continue
            if got[1]:
                oversize_skipped += 1
                if oversize_example is None:
                    oversize_example = rel
                continue
            with io.TextIOWrapper(io.BytesIO(got[0]), encoding="utf-8", errors="replace") as stream:
                content = stream.read()
        except OSError:
            continue
        if extractor is None:
            if path.suffix.lower() == ".h":
                # No checklist language for a .h header: apply the same
                # content refinement the builder uses, so C++ headers
                # aren't degraded through the C grammar (qualified
                # chains lost).
                from .languages import refine_language
                extractor = _extractor_for_language(
                    refine_language("c", str(path), content))
            else:
                extractor = _extractor_for(path.suffix)
        if extractor is None:
            continue
        try:
            graph = extractor(content)
        except Exception:
            logger.debug("call-graph extraction failed for %s", rel,
                         exc_info=True)
            continue
        estimated = estimate_call_graph_bytes(graph)
        if top_offender is None or estimated > top_offender[1]:
            top_offender = (rel, estimated)
        if estimated > max_total_bytes:
            # A single graph larger than the WHOLE budget can never
            # fit: refuse it and keep extracting — dropping only the
            # monster preserves cross-function context for every
            # small file behind it (measured: an input-cap call-dense
            # file retains ~53 MiB while a normal file retains
            # ~15-36 KiB, so the trade is one degenerate file's
            # context against thousands of ordinary files').
            budget_skipped += 1
            continue
        if retained_bytes + estimated > max_total_bytes:
            budget_exhausted = True
            budget_skipped += 1
            continue
        graphs[rel] = graph
        retained_bytes += estimated
    if skipped:
        # Hitting the cap means cross-function context is INCOMPLETE
        # for every consumer of this mapping — loud, not info-level.
        # Checklist mode only overflows past _CHECKLIST_MAX_FILES (the
        # derived cap covers the whole checklist below it); a bare
        # tree walk on a large target overflows at the 2000 default.
        logger.warning(
            "load_call_graphs: file cap (%d) reached — %d candidates "
            "skipped; cross-function detectors run with partial "
            "call-graph context (%s)",
            max_files, skipped,
            "checklist exceeds the checklist-mode ceiling"
            if derived and checklist is not None else
            "explicit max_files caller"
            if checklist is not None else
            "pass the run checklist to bound extraction to in-scope "
            "files",
        )
    if oversize_skipped:
        # The per-file input gate is a coverage gate too: an oversize
        # source contributes NO call edges, and the biggest files are
        # often the most central (amalgamations, generated cores).
        # Loud like its cap/budget siblings — never a silent continue.
        logger.warning(
            "load_call_graphs: %d file(s) over the per-file size gate "
            "(%d bytes) skipped unparsed (e.g. %r); cross-function "
            "detectors have no call-graph context for them",
            oversize_skipped, max_bytes, oversize_example,
        )
    if budget_skipped:
        # Hitting the budget means cross-function context is
        # INCOMPLETE for every consumer of this mapping — loud, not
        # info-level, and it names the pathological file: max_bytes
        # already gated input size, so the offender is call-DENSE and
        # the operator cannot find it by looking at file sizes.
        top_rel, top_est = top_offender if top_offender else ("?", 0)
        logger.warning(
            "load_call_graphs: retained-byte budget (%d bytes) "
            "reached — %d candidate(s) not retained; cross-function "
            "detectors run with partial call-graph context "
            "(retained ~%d bytes across %d graphs; top offender "
            "%r ~%d bytes)",
            max_total_bytes, budget_skipped, retained_bytes,
            len(graphs), top_rel, top_est,
        )
    return graphs


# At the very end so nothing defined below it can be forgotten — the
# previous mid-file placement silently omitted every extractor added
# after it (scala/kotlin/swift) plus load_call_graphs.
__all__ = [
    "INDIRECTION_BRACKET_DISPATCH",
    "INDIRECTION_DUNDER_IMPORT",
    "INDIRECTION_DYNAMIC_IMPORT",
    "INDIRECTION_EVAL",
    "INDIRECTION_FN_POINTER",
    "INDIRECTION_GETATTR",
    "INDIRECTION_GETATTR_OPAQUE",
    "INDIRECTION_IMPORTLIB",
    "INDIRECTION_REFLECT",
    "INDIRECTION_WILDCARD_IMPORT",
    "CALL_GRAPH_MAX_TOTAL_BYTES",
    "CallSite",
    "FileCallGraph",
    "estimate_call_graph_bytes",
    "extract_call_graph_c",
    "extract_call_graph_cpp",
    "extract_call_graph_csharp",
    "extract_call_graph_go",
    "extract_call_graph_java",
    "extract_call_graph_javascript",
    "extract_call_graph_kotlin",
    "extract_call_graph_lua",
    "extract_call_graph_php",
    "extract_call_graph_python",
    "extract_call_graph_ruby",
    "extract_call_graph_rust",
    "extract_call_graph_scala",
    "extract_call_graph_swift",
    "load_call_graphs",
    "build_reverse_edges",
]


FuncKey = tuple[str, str]


def build_reverse_edges(
    call_graphs: dict[str, FileCallGraph],
) -> dict[FuncKey, set[FuncKey]]:
    """Build a reverse call graph: callee → set of callers.

    Each key is ``(file, function)`` and maps to the set of
    ``(file, function)`` pairs that call it.  Same-file and cross-file
    edges are included (cross-file via bare-name matching).
    """
    reverse: dict[FuncKey, set[FuncKey]] = defaultdict(set)
    func_defined_in: dict[str, set[str]] = defaultdict(set)
    for filepath, graph in call_graphs.items():
        for call in graph.calls:
            if call.caller and call.caller != "<module>":
                func_defined_in[call.caller].add(filepath)

    for filepath, graph in call_graphs.items():
        for call in graph.calls:
            caller = call.caller or "<module>"
            caller_key: FuncKey = (filepath, caller)
            if len(call.chain) == 1:
                callee_name = call.chain[0]
                reverse[(filepath, callee_name)].add(caller_key)
                for other_file in func_defined_in.get(callee_name, ()):
                    if other_file != filepath:
                        reverse[(other_file, callee_name)].add(caller_key)
            elif len(call.chain) == 2 and call.chain[0] in ("self", "this"):
                reverse[(filepath, call.chain[1])].add(caller_key)
    return dict(reverse)
