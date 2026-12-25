"""Java intra-procedural CFG builder — the Java leg of the sanitizer-cut arc.

Mirrors :mod:`core.analysis.cfg_builder_cpp`'s contract: a
:class:`JavaCFG` satisfying :class:`core.analysis.dominators.Graph`,
with per-statement nodes carrying ``defs`` / ``uses`` /
``call_sites`` / ``may_escape`` so
:func:`core.analysis.sanitizer_cut.evaluate_finding` consumes it with
no language branches.

Soundness posture (the vertex cut's failure direction is MISSING
edges — a real path absent from the model can make the cut look
complete while execution bypasses it):

* Constructs whose control flow the builder cannot faithfully
  enumerate cause the whole build to REFUSE (return ``None``):
  lambdas, method references, anonymous / local classes,
  pattern-matching ``switch`` labels (``case Integer i when …``),
  ``yield``, assertions (enablement and optional operand evaluation are
  not inputs to this builder), explicit stores in lazy boolean RHS/ternary
  arms (no conditional GEN/KILL model), and ``switch`` used in VALUE position (its result
  feeding an expression). The resolver surfaces the refusal as a
  :class:`~core.analysis.finding_resolver.ResolutionFailure`, so the
  finding survives to the LLM — never a silent wrong graph.
* Statement-position ``switch`` IS modelled: classic groups with
  fall-through (the tail of group N flows into group N+1 unless a
  jump terminates it — a missing fall-through edge is the
  false-suppression direction), arrow rules without fall-through,
  ``break`` targeting the switch's join node (not the enclosing
  loop), and a missing ``default`` adding the condition → join edge.
  When the discriminant and every case label fold to compile-time
  constants (:mod:`core.analysis.const_fold_java` over the built
  graph's reaching definitions), the condition's edges to the
  non-selected groups are PRUNED — proof-backed dead-branch removal,
  the switch analog of the dead-branch ternary. Any refusal along
  the way keeps every edge (sound over-approximation) and is
  recorded in :attr:`JavaCFG.build_notes`.
* ``try`` / ``catch`` / ``finally`` is modelled with LIBERAL edges:
  every statement in a ``try`` body gets an edge to every catch
  handler's entry (any statement may throw). A ``finally`` is wired
  like a catch-all handler for ABRUPT completion too, not just the
  normal-completion tails: every statement under the try (body,
  resources, catch bodies) gets an edge into the finally's entry,
  ``break`` / ``continue`` route through the finally to their jump
  targets, and the finally's tails get edges to the method exit
  (covering in-flight exceptions and ``return`` / ``throw`` routed
  through it). Extra edges only add paths, which can only make
  suppression harder — conservative.
* Labeled ``break`` / ``continue`` refuse the build (rare, and a
  mis-targeted jump edge is a missing-path hazard); the unlabeled
  forms target the innermost loop like the C builder.

``may_escape`` (alias conservatism, mirroring the C leg's policy —
every Java object access is through a reference, so a field STORE is
the analog of C's ``->`` write):

* ``array_access`` anywhere in the statement (element aliasing);
* a field STORE (``obj.f = …`` / ``this.f = …``) — writes through a
  reference an alias may observe; plain field READS contribute the
  base name as a use and are not an escape (same as C's ``.`` rule);
* ``System.arraycopy`` calls (the bulk-copy analog).

Callable names are emitted FQN-RESOLVED against the file's explicit
imports so the sanitizer catalog can key on fully-qualified names:
``Encode.forHtml(x)`` under ``import org.owasp.encoder.Encode``
surfaces as ``org.owasp.encoder.Encode.forHtml``. Wildcard imports
resolve nothing (conservative — an unresolved name cannot match the
catalog, so it can never suppress). The chained singleton idiom
``ESAPI.encoder().encodeForHTML(x)`` surfaces with an explicit call
marker: ``org.owasp.esapi.ESAPI.encoder().encodeForHTML`` — only that
exact static-chain shape matches; an instance call
``enc.encodeForHTML(x)`` stays unresolved (no type inference, so no
suppression through it).
"""
from __future__ import annotations

from core.source.java_unicode import JAVA_UNICODE_UNVERIFIED, java_unicode_unverified

import logging
from dataclasses import dataclass
from typing import (
    Any,
)
from collections.abc import Iterable, Mapping

from core.analysis.cfg_node_tables import JAVA_TABLES as _NODE_TABLES

from core.analysis.cfg_builder import (
    ENTRY_LINENO,
    EXIT_LINENO,
    CallSite,
)
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tree_sitter import Node

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Node / graph types — same contract as CPPCFGNode / CPPCFG
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class JavaCFGNode:
    """One node of a Java method's control-flow graph. Field contract
    identical to :class:`core.analysis.cfg_builder_cpp.CPPCFGNode`."""
    kind: str          # "entry" | "exit" | "stmt"
    lineno: int
    label: str
    calls: frozenset[str] = frozenset()
    defs: frozenset[str] = frozenset()
    uses: frozenset[str] = frozenset()
    call_sites: tuple[CallSite, ...] = ()
    may_escape: bool = False

    def __repr__(self) -> str:                              # pragma: no cover
        return (
            f"JavaCFGNode({self.kind}, L{self.lineno}, "
            f"{self.label!r}, defs={set(self.defs)!r}, "
            f"uses={set(self.uses)!r})"
        )


@dataclass(frozen=True)
class JavaCFG:
    """Concrete Graph for one Java method / constructor."""
    function_name: str
    file_path: str
    language: str
    entry_node: JavaCFGNode
    exit_node: JavaCFGNode
    _nodes: tuple[JavaCFGNode, ...]
    _adjacency: dict[JavaCFGNode, tuple[JavaCFGNode, ...]]
    params: tuple[str, ...] = ()
    # Mechanism telemetry: which optional modelling steps fired
    # ("switch:constant-resolved", "switch:all-branches", …). Additive
    # — consumers must tolerate an empty tuple.
    build_notes: tuple[str, ...] = ()

    @property
    def entry(self) -> JavaCFGNode:
        return self.entry_node

    def nodes(self) -> Iterable[JavaCFGNode]:
        return self._nodes

    def successors(self, node: JavaCFGNode) -> Iterable[JavaCFGNode]:
        return self._adjacency.get(node, ())


# ---------------------------------------------------------------------------
# Tree-sitter wiring
# ---------------------------------------------------------------------------


def _get_parser():
    """Lazy-load the tree-sitter Java parser; ``None`` when the
    grammar isn't installed (degrade-cleanly, same as the C leg)."""
    try:
        import tree_sitter_java as ts_lang
        from core.inventory.call_graph import _get_ts_parser
        return _get_ts_parser(ts_lang.language)
    except ImportError:
        return None


_METHOD_DECL = "method_declaration"
_CTOR_DECL = "constructor_declaration"
_BLOCK = "block"
_CTOR_BODY = "constructor_body"

_IF = "if_statement"
_WHILE = "while_statement"
_FOR = "for_statement"
_ENHANCED_FOR = "enhanced_for_statement"
_DO = "do_statement"
_RETURN = "return_statement"
_BREAK = "break_statement"
_CONTINUE = "continue_statement"
_THROW = "throw_statement"
_TRY = "try_statement"
_TRY_WITH_RES = "try_with_resources_statement"
_SYNCHRONIZED = "synchronized_statement"
_LABELED = "labeled_statement"

_EXPR_STMT = "expression_statement"
_LOCAL_VAR_DECL = "local_variable_declaration"
_VAR_DECLARATOR = "variable_declarator"
_ASSIGNMENT = "assignment_expression"
_UPDATE = "update_expression"
_METHOD_INVOCATION = "method_invocation"
_OBJECT_CREATION = "object_creation_expression"
_FIELD_ACCESS = "field_access"
_ARRAY_ACCESS = "array_access"
_IDENT = "identifier"
_CAST = "cast_expression"
_PARENS = "parenthesized_expression"

# Constructs the builder REFUSES (soundness: their control/data flow
# can't be faithfully modelled intra-procedurally). switch stays in
# this set so a switch nested in VALUE position (inside any
# expression payload) refuses via _subtree_has_refused; statement-
# position switch is dispatched to _build_switch BEFORE this check.
# Single-homed in cfg_node_tables (grammar-validated by its closure
# test — a dead / renamed node name fails CI instead of silently
# disarming the refusal).
_REFUSED_NODE_TYPES = _NODE_TABLES.refused

# The pinned grammar emits ``switch_expression`` for BOTH statement-
# and value-position switches (``switch_statement`` is not a node kind
# it produces — the cfg_node_tables closure test enforces liveness).
_SWITCH_TYPES = ("switch_expression",)
_SWITCH_GROUP = "switch_block_statement_group"
_SWITCH_RULE = "switch_rule"
_SWITCH_LABEL = "switch_label"
_YIELD = "yield_statement"

# Bulk-copy analog: writes through a destination reference the value
# gate can't follow.
_BULK_COPY_CALLS = frozenset({"System.arraycopy"})


# ---------------------------------------------------------------------------
# Import table — FQN resolution for callable names
# ---------------------------------------------------------------------------


def _node_text(n) -> str:
    return n.text.decode("utf-8", errors="replace") if n is not None else ""


def build_import_map(root) -> tuple[Mapping[str, str], Mapping[str, str]]:
    """Parse the compilation unit's import declarations.

    Returns ``(type_imports, static_imports)``:

    * ``type_imports``:   simple class name → FQN
      (``Encode`` → ``org.owasp.encoder.Encode``)
    * ``static_imports``: simple member name → FQN
      (``forHtml`` → ``org.owasp.encoder.Encode.forHtml``)

    Wildcard imports are skipped — an unresolvable simple name stays
    unresolved and can never match a catalog FQN (conservative).
    """
    types: dict[str, str] = {}
    statics: dict[str, str] = {}
    for child in root.children:
        if child.type != "import_declaration":
            continue
        is_static = any(
            (not c.is_named) and _node_text(c) == "static"
            for c in child.children
        )
        has_wildcard = any(c.type == "asterisk" for c in child.children)
        if has_wildcard:
            continue
        scoped = next(
            (c for c in child.children if c.type == "scoped_identifier"),
            None,
        )
        if scoped is None:
            continue
        fqn = _node_text(scoped)
        simple = fqn.rsplit(".", 1)[-1]
        if is_static:
            statics[simple] = fqn
        else:
            types[simple] = fqn
    return types, statics


# ---------------------------------------------------------------------------
# Expression helpers
# ---------------------------------------------------------------------------


def _unwrap_value_expr(n):
    """Strip casts and parens without changing symbol identity."""
    cur = n
    while cur is not None:
        if cur.type == _CAST:
            val = cur.child_by_field_name("value")
            if val is None:
                return cur
            cur = val
            continue
        if cur.type == _PARENS:
            inner = next((c for c in cur.children if c.is_named), None)
            if inner is None:
                return cur
            cur = inner
            continue
        return cur
    return n


def _base_ident(n: Node | None) -> str | None:
    """Leftmost identifier: ``a.b.c`` → ``a``; ``arr[i]`` → ``arr``."""
    if n is None:
        return None
    if n.type == _IDENT:
        return _node_text(n)
    if n.type == _FIELD_ACCESS:
        return _base_ident(n.child_by_field_name("object"))
    if n.type == _ARRAY_ACCESS:
        return _base_ident(n.child_by_field_name("array"))
    for c in n.children:
        if c.is_named:
            r = _base_ident(c)
            if r is not None:
                return r
    return None


def _dotted_chain(n: Node | None) -> str | None:
    """Render an identifier / field_access chain as a dotted string.
    ``org.owasp.esapi.ESAPI`` (parsed as nested field_access) →
    ``"org.owasp.esapi.ESAPI"``. Anything else → None."""
    if n is None:
        return None
    if n.type == _IDENT:
        return _node_text(n)
    if n.type == _FIELD_ACCESS:
        obj = _dotted_chain(n.child_by_field_name("object"))
        field = n.child_by_field_name("field")
        if obj is not None and field is not None:
            return f"{obj}.{_node_text(field)}"
    return None


class _NameResolver:
    """FQN-resolves callable names against the file's imports.

    ``local_scopes`` (optional; any object with
    ``vouches(name, byte) -> bool`` — a :class:`_LocalNameScopes` or
    :class:`_FileLocalScopes`) is the positional identity gate: Java
    permits variables named like imported classes (JLS 6.4.2
    obscuring), so a chain head vouched as a local/param AT THE USE
    SITE must never resolve through the import map — the receiver is
    a value of unknown runtime type, and resolving it forged the
    catalog class's static identity for an arbitrary instance call.
    ``None`` keeps the historical (import-map-only) behavior for
    callers with no scope information."""

    def __init__(self, type_imports: Mapping[str, str],
                 static_imports: Mapping[str, str],
                 local_scopes=None,
                 file_method_names: frozenset[str] = frozenset(),
                 type_shadows: frozenset[str] = frozenset()) -> None:
        self.types = dict(type_imports)
        self.statics = dict(static_imports)
        self.local_scopes = local_scopes
        # Bare-call twin of the obscuring rule: methods of the
        # enclosing class shadow single-static-imports (JLS 15.12.1),
        # so a bare call whose simple name is declared as a method
        # ANYWHERE in this file must not resolve through the static
        # import map (conservative over the whole file — the refusal
        # direction; kin of the KNOWN bare-call binding class).
        self.file_method_names = file_method_names
        # Type-shadows-type leg (JLS 6.4.1): a member type declared in
        # the file — or a type parameter — shadows a single-type
        # import for simple-name references, so a chain head (or a
        # creation type) in this set must never vouch the imported
        # FQN. File-wide is conservative (refusal direction).
        self.type_shadows = type_shadows

    def vouches_local(self, name: str, byte: int) -> bool:
        return self.local_scopes is not None \
            and self.local_scopes.vouches(name, byte)

    def _resolve_chain(self, chain: str, head_byte: int | None = None) -> str:
        head, _, rest = chain.partition(".")
        if head_byte is not None and self.vouches_local(head, head_byte):
            # Obscured by a local — stays an unresolved instance
            # chain (simple names never match catalog FQN keys).
            return chain
        if head in self.type_shadows:
            # Shadowed by a same-file type / type parameter — the
            # simple name binds the REPO's type, not the import.
            return chain
        fqn = self.types.get(head)
        if fqn is not None:
            return f"{fqn}.{rest}" if rest else fqn
        return chain

    def callable_name(self, invocation: Node) -> str | None:
        """Resolved dotted name for one ``method_invocation`` (or
        ``object_creation_expression`` → ``new <Type>``)."""
        if invocation.type == _OBJECT_CREATION:
            ty = invocation.child_by_field_name("type")
            ty_text = _node_text(ty) if ty is not None else None
            if not ty_text:
                return None
            if ty_text.split("<", 1)[0].strip() in self.type_shadows:
                return "new " + ty_text
            return "new " + self.types.get(ty_text, ty_text)
        name_node = invocation.child_by_field_name("name")
        if name_node is None:
            return None
        simple = _node_text(name_node)
        obj = invocation.child_by_field_name("object")
        if obj is None:
            # Bare call — resolves only via a static import, and only
            # when no same-file method shadows the imported name.
            fqn = self.statics.get(simple)
            if fqn is not None and simple not in self.file_method_names:
                return fqn
            return simple
        obj = _unwrap_value_expr(obj)
        if obj.type == _METHOD_INVOCATION:
            # Chained call: mark the receiver as a CALL explicitly so
            # only the exact static-chain idiom can match a catalog
            # key (``…ESAPI.encoder().encodeForHTML``).
            inner = self.callable_name(obj)
            if inner is None:
                return None
            return f"{inner}().{simple}"
        if obj.type == _OBJECT_CREATION:
            # Instance-creation receiver (``new Helper().m(...)``):
            # carries the explicit call marker so it can never collide
            # with a static-chain catalog key, and so the wrapper
            # binder can match the exact idiom.
            inner = self.callable_name(obj)
            if inner is None:
                return None
            return f"{inner}().{simple}"
        chain = _dotted_chain(obj)
        if chain is None:
            return None
        return f"{self._resolve_chain(chain, obj.start_byte)}.{simple}"


def _arg_surface_names(invocation: Node) -> frozenset[str]:
    """Bare-name surface of a call's arguments — identifiers and the
    base of field / array accesses; nested calls, literals, binary
    expressions contribute nothing (same under-count rationale as the
    C leg)."""
    args = invocation.child_by_field_name("arguments")
    if args is None:
        return frozenset()
    names: set[str] = set()
    for child in args.children:
        if not child.is_named:
            continue
        unwrapped = _unwrap_value_expr(child)
        if unwrapped.type == _IDENT:
            names.add(_node_text(unwrapped))
        elif unwrapped.type in (_FIELD_ACCESS, _ARRAY_ACCESS):
            base = _base_ident(unwrapped)
            if base is not None:
                names.add(base)
    return frozenset(names)


def _arg_deep_names(invocation: Node, resolver) -> frozenset[str]:
    """Names referenced anywhere inside the call's argument subtrees —
    the sink-arg fallback surface (see CallSite.arg_deep_names).
    Reuses the load-position walker, so callee names are excluded and
    static-class receivers don't count as value uses."""
    args = invocation.child_by_field_name("arguments")
    if args is None:
        return frozenset()
    names: set[str] = set()
    for child in args.children:
        if child.is_named:
            names |= _walk_uses(child, resolver)
    return frozenset(names)


def _walk_uses(n, resolver, *, exclude: set | None = None) -> frozenset[str]:
    """Identifiers in load position: callee names are excluded (they
    become call sites), field/array accesses contribute their base."""
    if exclude is None:
        exclude = set()
    out: set[str] = set()
    stack = [n] if n is not None else []
    while stack:
        cur = stack.pop()
        t = cur.type
        if t in (_METHOD_INVOCATION, _OBJECT_CREATION):
            obj = cur.child_by_field_name("object")
            if obj is not None:
                obj_u = _unwrap_value_expr(obj)
                # A static-class receiver (import-resolved or dotted
                # package chain) is a namespace, not a value use; a
                # plain-variable / chained receiver is a value use —
                # including a local that OBSCURES an imported type
                # name (positional vouch wins over the import map).
                if obj_u.type == _IDENT and (
                        _node_text(obj_u) not in resolver.types
                        or resolver.vouches_local(
                            _node_text(obj_u), obj_u.start_byte)):
                    out.add(_node_text(obj_u))
                elif obj_u.type != _IDENT:
                    # Receivers are evaluated expressions too: array
                    # indices, field bases, conditional arms and embedded
                    # assignments can all read locals. Reuse the ordinary
                    # walker, including its type-namespace filtering.
                    stack.append(obj_u)
            args = cur.child_by_field_name("arguments")
            if args is not None:
                stack.extend(c for c in args.children if c.is_named)
            continue
        if t == _IDENT:
            key = (cur.start_byte, cur.end_byte)
            if key not in exclude:
                out.add(_node_text(cur))
            continue
        if t == _FIELD_ACCESS:
            base = _base_ident(cur)
            if base is not None and (
                    base not in resolver.types
                    or resolver.vouches_local(base, cur.start_byte)):
                out.add(base)
            obj = cur.child_by_field_name("object")
            if obj is not None:
                obj_u = _unwrap_value_expr(obj)
                if obj_u.type != _IDENT:
                    # The member identifier is not a local load, but its
                    # computed receiver still evaluates all input reads.
                    stack.append(obj_u)
            continue
        stack.extend(c for c in cur.children if c.is_named)
    return frozenset(out)


def _walk_call_sites(
    n, resolver, *, assigned_for_root: frozenset[str] = frozenset(),
) -> tuple[CallSite, ...]:
    """Every call in ``n`` as :class:`CallSite`, sorted so
    ``call_sites[-1]`` is the syntactic outermost (end-byte order,
    matching both existing builders)."""
    out: list[tuple[int, int, CallSite]] = []
    root_id = id(_unwrap_value_expr(n)) if n is not None else None

    def visit(node: Node) -> None:
        if node.type in (_METHOD_INVOCATION, _OBJECT_CREATION):
            name = resolver.callable_name(node)
            is_root = id(node) == root_id or \
                id(_unwrap_value_expr(node)) == root_id
            assigned = assigned_for_root if is_root else frozenset()
            if name is not None:
                out.append((node.end_byte, id(node), CallSite(
                    name=name,
                    arg_names=_arg_surface_names(node),
                    assigned_names=assigned,
                    lineno=node.start_point[0] + 1,
                    col_offset=node.start_point[1],
                    arg_deep_names=_arg_deep_names(node, resolver),
                )))
            obj = node.child_by_field_name("object")
            if obj is not None:
                # A computed receiver still evaluates its subexpressions even
                # when the outer callable name cannot be resolved. Inner
                # observations never inherit the outer result's capture.
                visit(_unwrap_value_expr(obj))
            args = node.child_by_field_name("arguments")
            if args is not None:
                for c in args.children:
                    if c.is_named:
                        visit(c)
            return
        for c in node.children:
            if c.is_named:
                visit(c)

    if n is not None:
        visit(n)
    out.sort(key=lambda t: (t[0], t[1]))
    return tuple(cs for _, _, cs in out)


def _subtree_may_escape(n, resolver) -> bool:
    """Java escape policy: array_access anywhere; field STORE
    (assignment or increment/decrement); System.arraycopy."""
    if n is None:
        return False
    stack = [n]
    while stack:
        cur = stack.pop()
        t = cur.type
        if t == _ARRAY_ACCESS:
            return True
        if t == _ASSIGNMENT:
            lhs = cur.child_by_field_name("left")
            if lhs is not None and lhs.type == _FIELD_ACCESS:
                return True
        if t == _UPDATE:
            operands = cur.named_children
            target = _unwrap_value_expr(operands[0]) if len(operands) == 1 else None
            if target is not None and target.type == _FIELD_ACCESS:
                return True
        if t == _METHOD_INVOCATION:
            name = resolver.callable_name(cur)
            if name in _BULK_COPY_CALLS:
                return True
        stack.extend(c for c in cur.children if c.is_named)
    return False


def _subtree_has_refused(n) -> bool:
    if n is None:
        return False
    # One walk retains execution context: lazy RHS/ternary arms may not
    # execute, so their explicit GEN/KILL stores cannot be mandatory payloads.
    # No boolean feasibility or conditional-effect graph is inferred here.
    stack = [(n, False)]
    while stack:
        cur, optional = stack.pop()
        if cur.type in _REFUSED_NODE_TYPES:
            return True
        if optional and cur.type in (_ASSIGNMENT, _UPDATE):
            raise _RefusedConstruct("conditionally evaluated store")
        optional_children: tuple[Node | None, ...] = ()
        if cur.type == "binary_expression":
            operator = cur.child_by_field_name("operator")
            if operator is not None and operator.type in ("&&", "||"):
                optional_children = (cur.child_by_field_name("right"),)
        elif cur.type == "ternary_expression":
            optional_children = (cur.child_by_field_name("consequence"),
                                 cur.child_by_field_name("alternative"))
        stack.extend((child, optional or child in optional_children)
                     for child in cur.children if child.is_named)
    return False


# ---------------------------------------------------------------------------
# Statement payloads
# ---------------------------------------------------------------------------


def _payload_from_local_var_decl(decl, resolver):
    defs: set[str] = set()
    uses: set[str] = set()
    calls: set[str] = set()
    css: list[CallSite] = []
    # Declarators share a CFG node. An embedded write in another
    # initializer must not borrow an earlier call's return identity.
    rebound: set[str] = set()
    for child in decl.children:
        if child.type == _VAR_DECLARATOR:
            rebound |= _embedded_store_names(child.child_by_field_name("value"))
    for child in decl.children:
        if child.type != _VAR_DECLARATOR:
            continue
        name_node = child.child_by_field_name("name")
        tgt = _node_text(name_node) if name_node is not None else None
        if tgt:
            defs.add(tgt)
        val = child.child_by_field_name("value")
        if val is not None:
            assigned = frozenset({tgt}) if tgt and tgt not in rebound else frozenset()
            css.extend(_walk_call_sites(
                val, resolver, assigned_for_root=assigned))
            uses |= _walk_uses(val, resolver)
            # Embedded stores in the INITIALIZER (``String z =
            # (y = x);``) — same invisible-definer hazard as the
            # condition contexts; see _embedded_store_names.
            defs |= _embedded_store_names(val)
    calls = {cs.name for cs in css}
    return frozenset(calls), frozenset(defs), frozenset(uses), tuple(css)


def _payload_from_assignment(
        expr: Node, resolver,
        local_scopes: "_LocalNameScopes | None" = None):
    lhs = expr.child_by_field_name("left")
    rhs = expr.child_by_field_name("right")
    op_node = expr.child_by_field_name("operator")
    op = _node_text(op_node) if op_node is not None else "="
    lhs_name = _base_ident(lhs) if lhs is not None else None
    defs = frozenset({lhs_name}) if lhs_name else frozenset()
    uses: set[str] = set()
    css: list[CallSite] = []
    if lhs is not None and lhs.type != _IDENT:
        # Java evaluates the destination before the RHS. These calls compute
        # a store location, not the value assigned to any output symbol.
        css.extend(_walk_call_sites(lhs, resolver))
    if op != "=" and lhs_name:
        uses.add(lhs_name)
    if rhs is not None:
        # Assignment through a field / array LHS is NOT a clean
        # rebinding of the base name — the sanitizer-output identity
        # doesn't transfer. Neither is a BARE-NAME store to a name
        # that no in-scope preceding declarator of the enclosing
        # method vouches for: Java resolves ``data = …`` with no
        # local ``data`` in scope AT THE STORE to a FIELD write,
        # which any interleaved call can rewrite. Only a
        # plain-identifier LHS a declarator positionally vouches for
        # earns assigned_names (may_escape additionally covers the
        # store).
        clean_lhs = (lhs is not None and lhs.type == _IDENT
                     and op == "=" and local_scopes is not None
                     and lhs_name is not None
                     and local_scopes.vouches(lhs_name, lhs.start_byte))
        assigned = defs if clean_lhs else frozenset()
        css.extend(_walk_call_sites(rhs, resolver, assigned_for_root=assigned))
        uses |= _walk_uses(rhs, resolver)
        # Embedded stores in the RHS (``z = (y = x);``) — defs only,
        # never assigned_names; see _embedded_store_names.
        defs = defs | _embedded_store_names(rhs)
    if lhs is not None and lhs.type != _IDENT:
        # Evaluating the store location can itself rebind another local.
        # These writes are definers, never captures of the outer RHS.
        defs = defs | _embedded_store_names(lhs)
        uses |= _walk_uses(lhs, resolver)
    calls = {cs.name for cs in css}
    return frozenset(calls), defs, frozenset(uses), tuple(css)


def _embedded_store_names(n) -> frozenset[str]:
    """Store-side base names of assignments, updates,
    try-with-resources declarators, and pattern-variable bindings
    (``instanceof`` / ``type_pattern`` / record patterns) EMBEDDED in
    an expression subtree (a condition, a for-update, a call
    argument, a resource clause).

    ``if (flag && (y = x) != null)`` writes ``y``; a payload with
    ``defs=∅`` makes that definer invisible to reaching-defs, so the
    value-bound gate's condition-3 exclusivity ("EVERY reaching
    definer of sink_arg is a sanitizer output") holds falsely and a
    live re-taint suppresses. Recording the def only (never
    ``assigned_names`` on a call site) is the refusal direction: the
    extra definer can break an exclusivity proof but never grants
    sanitizer-output identity.
    """
    return frozenset(name for name, _ in _embedded_store_sites(n))


def _embedded_store_sites(n) -> tuple[tuple[str, int], ...]:
    """``(name, store_byte)`` pairs for the same stores
    :func:`_embedded_store_names` collects — positional so the scope
    oracle can bind each store site to a preceding in-scope
    declarator rather than method-wide name presence."""
    if n is None:
        return ()
    out: list[tuple[str, int]] = []
    stack = [n]
    while stack:
        cur = stack.pop()
        if cur.type == _ASSIGNMENT:
            name = _base_ident(cur.child_by_field_name("left"))
            if name:
                out.append((name, cur.start_byte))
        elif cur.type == _UPDATE:
            name = _base_ident(cur)
            if name:
                out.append((name, cur.start_byte))
        elif cur.type in ("resource", "instanceof_expression"):
            name_node = cur.child_by_field_name("name")
            name = _node_text(name_node) if name_node is not None else None
            if name:
                out.append((name, cur.start_byte))
        elif cur.type in ("type_pattern", "record_pattern_component"):
            # Pattern variables bind on match — ``if (o instanceof
            # String x)`` / record components. Same invisible-definer
            # hazard as the resource clause: the binding is an
            # identifier the Store-shaped walks never see, and a
            # pattern may legally shadow a same-named field.
            for c in cur.children:
                if c.type == _IDENT:
                    out.append((_node_text(c), cur.start_byte))
        stack.extend(c for c in cur.children if c.is_named)
    return tuple(out)


def _payload_from_subtree(n, resolver):
    if n is None:
        return frozenset(), frozenset(), frozenset(), ()
    css = _walk_call_sites(n, resolver)
    return (
        frozenset({cs.name for cs in css}),
        _embedded_store_names(n),
        _walk_uses(n, resolver),
        css,
    )


# ---------------------------------------------------------------------------
# Method discovery
# ---------------------------------------------------------------------------


def _method_name(decl: Node) -> str | None:
    n = decl.child_by_field_name("name")
    return _node_text(n) if n is not None else None


def _method_params(decl) -> tuple[str, ...]:
    params = decl.child_by_field_name("parameters")
    if params is None:
        return ()
    out: list[str] = []
    for p in params.children:
        if p.type not in ("formal_parameter", "spread_parameter"):
            continue
        name_node = p.child_by_field_name("name")
        if name_node is None:
            # spread_parameter nests its name inside a
            # variable_declarator. (Named ``spread_decl`` — rebinding
            # the function's own ``decl`` parameter here was a trap
            # for the next loop iteration's reader.)
            spread_decl = next(
                (c for c in p.children if c.type == _VAR_DECLARATOR), None)
            if spread_decl is not None:
                name_node = spread_decl.child_by_field_name("name")
        if name_node is not None:
            out.append(_node_text(name_node))
    return tuple(out)


# Nested scopes whose declarations are NOT locals of the enclosing
# method (a local class's fields/locals, an anonymous class's or local
# record/enum/interface body's members, a lambda's parameters). The
# builder refuses methods containing these anyway; the collector still
# stops at them so the const-index reuse stays sound on its own.
# Single-homed in cfg_node_tables (grammar-validated).
_LOCAL_SCOPE_BARRIERS = _NODE_TABLES.scope_barriers

# Constructs that bound a declarator's vouch window: a declaration
# inside one of these is out of scope past its end. Missing a member
# here widens a window toward the method end (suppression-ward), so
# the set errs inclusive — an over-narrow window only refuses.
# Single-homed in cfg_node_tables (grammar-validated).
_LOCAL_SCOPE_BOUNDS = _NODE_TABLES.scope_bounds


class _LocalNameScopes:
    """Positional scope oracle over a method's declared locals/params.

    Each declared name carries vouch windows ``[declarator_start,
    enclosing_scope_end)``: a bare-name store earns local-grade
    semantics only when some window of its name contains the store's
    byte offset. Flat per-method name membership was steerable — a
    dead block-scoped declarator anywhere in the method (after the
    sink, in unreachable code) re-armed local-grade semantics for
    every same-named FIELD store. Binding the store site to a
    declarator that PRECEDES it inside a live scope closes that;
    Java's declare-before-use rule for locals means the positional
    check never refuses a genuinely local store."""

    __slots__ = ("_windows",)

    def __init__(
        self, windows: dict[str, tuple[tuple[int, int], ...]],
    ) -> None:
        self._windows = windows

    def vouches(self, name: str, store_byte: int) -> bool:
        return any(
            lo <= store_byte < hi
            for lo, hi in self._windows.get(name, ())
        )


_EMPTY_LOCAL_SCOPES = _LocalNameScopes({})

# Scope shapes whose bodies bind their own locals. Lambdas are their
# own scope too: a bare-name store inside one is either a lambda
# local (its params/declarators) or a field — never an enclosing-
# method local (Java's effectively-final rule forbids that write).
# Single-homed here; the const-fold index imports it.
METHOD_SCOPE_TYPES = frozenset({
    "method_declaration",
    "constructor_declaration",
    "compact_constructor_declaration",
    "static_initializer",
    "lambda_expression",
})


class _FileLocalScopes:
    """File-wide positional vouch oracle: for a (name, byte) query the
    INNERMOST method-like scope containing the byte decides, via its
    :class:`_LocalNameScopes`. Built once per file for consumers that
    walk whole files (wrapper-summary call indexing, the array /
    collection element indexes) and therefore have no single method's
    oracle at hand."""

    __slots__ = ("_scopes",)

    def __init__(self, root: Node) -> None:
        self._scopes: list[tuple[int, int, _LocalNameScopes]] = []
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type in METHOD_SCOPE_TYPES:
                self._scopes.append(
                    (n.start_byte, n.end_byte, _declared_local_scopes(n)))
            stack.extend(c for c in n.children if c.is_named)

    def vouches(self, name: str, byte: int) -> bool:
        innermost: tuple[int, int, _LocalNameScopes] | None = None
        for s, e, oracle in self._scopes:
            if s <= byte <= e and (
                    innermost is None
                    or (e - s) < (innermost[1] - innermost[0])):
                innermost = (s, e, oracle)
        return innermost is not None \
            and innermost[2].vouches(name, byte)


def _declared_local_scopes(decl: Node) -> _LocalNameScopes:
    """Positional oracle for every name ``decl`` (a method /
    constructor / initializer declaration) binds as a local or
    parameter: formal parameters, declarators, catch parameters,
    enhanced-for variables, try-with-resources names, and pattern
    bindings (``instanceof String x``, ``type_pattern`` /
    record-pattern components).

    This is the scope oracle behind the value gate's "Java locals
    are unaliasable" premise: an identifier-LHS store that no
    in-scope PRECEDING declarator vouches for resolves to a field
    (or an outer binding) that interleaved calls can rewrite, so it
    must not earn local-grade rebinding semantics.
    """
    windows: dict[str, list[tuple[int, int]]] = {}

    def add(name: str, decl_byte: int, bound_end: int) -> None:
        windows.setdefault(name, []).append((decl_byte, bound_end))

    for p in _method_params(decl):
        add(p, decl.start_byte, decl.end_byte)
    body = decl.child_by_field_name("body")
    if body is None:
        body = next((c for c in decl.children if c.type == _BLOCK), None)
    if body is None:
        return _LocalNameScopes(
            {k: tuple(v) for k, v in windows.items()})
    stack: list[tuple[Node, int]] = [(body, body.end_byte)]
    while stack:
        cur, bound = stack.pop()
        t = cur.type
        if t in _LOCAL_SCOPE_BARRIERS:
            continue
        if t in _LOCAL_SCOPE_BOUNDS:
            bound = min(bound, cur.end_byte)
        if t == _VAR_DECLARATOR:
            nm = cur.child_by_field_name("name")
            if nm is not None and nm.type == _IDENT:
                add(_node_text(nm), cur.start_byte, bound)
        elif t == "catch_formal_parameter":
            idents = [c for c in cur.children if c.type == _IDENT]
            if idents:
                add(_node_text(idents[-1]), cur.start_byte, bound)
        elif t in (_ENHANCED_FOR, "resource", "instanceof_expression"):
            nm = cur.child_by_field_name("name")
            if nm is not None and nm.type == _IDENT:
                add(_node_text(nm), cur.start_byte, bound)
        elif t in ("type_pattern", "record_pattern_component"):
            for c in cur.children:
                if c.type == _IDENT:
                    add(_node_text(c), cur.start_byte, bound)
        stack.extend(
            (c, bound) for c in cur.children if c.is_named)
    return _LocalNameScopes({k: tuple(v) for k, v in windows.items()})


def _type_shadow_names_at(node: Node, *, include_top_level: bool = False) -> frozenset[str]:
    """Member/local types and type parameters visible at this use site.

    Unlike the catalog's conservative file-wide veto, this excludes
    unrelated sibling scopes and local declarations after the use.
    Top-level types remain available to the cross-file resolver unless
    explicitly requested for a context-free JVM shortcut check.
    """
    out: set[str] = set()
    use_start = node.start_byte
    parent = node.parent
    while parent is not None:
        parameters = parent.child_by_field_name("type_parameters")
        if parameters is not None:
            out.update(_file_type_shadow_names(parameters))
        member_scope = (parent.type in _NODE_TABLES.scope_barriers
                        or (include_top_level and parent.type == "program"))
        local_scope = parent.type in _NODE_TABLES.scope_bounds
        if member_scope or local_scope:
            children = list(parent.named_children)
            for child in children:
                if child.type in ("enum_body_declarations", "switch_block_statement_group"):
                    children.extend(child.named_children)
                elif child.type in ("class_declaration", "interface_declaration",
                                    "enum_declaration", "record_declaration",
                                    "annotation_type_declaration"):
                    if member_scope or child.start_byte <= use_start:
                        name = child.child_by_field_name("name")
                        if name is not None:
                            out.add(_node_text(name))
        parent = parent.parent
    return frozenset(out)


def _file_type_shadow_names(root: Node) -> frozenset[str]:
    """Simple names of every class-like type declared anywhere in the
    file, plus every type-parameter name — the JLS 6.4.1 type-shadow
    set for _NameResolver. A member type wins over a single-type
    import for simple-name references; a type variable shadows both.
    File-wide (including nested inner classes whose simple names are
    not actually in scope everywhere) is conservative — blocking a
    name only refuses catalog identity, never grants it."""
    out: set[str] = set()
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type in ("class_declaration", "interface_declaration",
                      "enum_declaration", "record_declaration",
                      "annotation_type_declaration"):
            nm = n.child_by_field_name("name")
            if nm is not None:
                out.add(_node_text(nm))
        elif n.type == "type_parameter":
            for c in n.children:
                if c.type in (_IDENT, "type_identifier"):
                    out.add(_node_text(c))
                    break
        stack.extend(c for c in n.children if c.is_named)
    return frozenset(out)


def _file_method_names(root: Node) -> frozenset[str]:
    """Simple names of every method declared anywhere in the file —
    the bare-call static-import shadow set (see _NameResolver)."""
    out: set[str] = set()
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == _METHOD_DECL:
            nm = n.child_by_field_name("name")
            if nm is not None:
                out.add(_node_text(nm))
        stack.extend(c for c in n.children if c.is_named)
    return frozenset(out)


def find_enclosing_method(
    source_text: str, source_line: int, sink_line: int,
    *,
    _ts_tree: "Any | None" = None,
) -> tuple[str | None, int]:
    """Smallest method / constructor declaration spanning
    [source_line, sink_line]. Returns ``(name, header_line)`` or
    ``(None, 0)``.

    ``_ts_tree`` — when the caller already holds a tree-sitter tree
    for the same ``source_text``, pass it here to skip the redundant
    ``parser.parse()``.
    """
    if _ts_tree is not None:
        tree = _ts_tree
    else:
        parser = _get_parser()
        if parser is None:
            return None, 0
        tree = parser.parse(source_text.encode("utf-8", errors="replace"))
    lo, hi = min(source_line, sink_line), max(source_line, sink_line)
    best: tuple[int, str, int] | None = None
    stack = [tree.root_node]
    while stack:
        cur = stack.pop()
        if cur.type in (_METHOD_DECL, _CTOR_DECL):
            start = cur.start_point[0] + 1
            end = cur.end_point[0] + 1
            if start <= lo and hi <= end:
                name = _method_name(cur)
                if name is not None:
                    span = end - start
                    if best is None or span < best[0]:
                        best = (span, name, start)
        stack.extend(c for c in cur.children if c.is_named)
    if best is None:
        return None, 0
    return best[1], best[2]


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------


class _RefusedConstruct(Exception):
    """Internal: body contains a construct the builder refuses."""


@dataclass
class _FinallyFrame:
    """One enclosing ``finally`` during try-region construction.

    ``entry`` is the synthetic node abrupt completions flow into;
    ``jump_targets`` collects the real targets of ``break`` /
    ``continue`` statements seen while the frame was open, so the
    finally's tails can be wired onward to them (control that jumps
    out of a ``try`` runs the finally FIRST, then lands on the jump
    target — modelling the jump without the finally leg would hide
    the finally's statements from every jump path)."""

    entry: JavaCFGNode
    jump_targets: list[JavaCFGNode]


class _JavaCFGBuilder:
    def __init__(self, function_name: str, file_path: str,
                 resolver: _NameResolver,
                 local_scopes: _LocalNameScopes = _EMPTY_LOCAL_SCOPES,
                 ) -> None:
        self.function_name = function_name
        self.file_path = file_path
        self.resolver = resolver
        # Positional scope oracle over the method's declared
        # locals/params. The fail-closed default (empty) demotes
        # EVERY bare-name store to may_escape — refusal direction —
        # so a caller that forgets the scope oracle can only
        # over-refuse.
        self._local_scopes = local_scopes
        self.entry = JavaCFGNode(
            kind="entry", lineno=ENTRY_LINENO,
            label=f"ENTRY:{function_name}",
        )
        self.exit = JavaCFGNode(
            kind="exit", lineno=EXIT_LINENO,
            label=f"EXIT:{function_name}",
        )
        self._adjacency: dict[JavaCFGNode, list[JavaCFGNode]] = {}
        self._all_nodes: list[JavaCFGNode] = [self.entry, self.exit]
        # Hash-set twin of _all_nodes for the _make_node collision
        # probe — a list scan per node made CFG construction quadratic
        # in statement count (machine-generated/hostile sources reach
        # 100k+ statements per function). _all_nodes keeps ordering.
        self._node_seen: set[JavaCFGNode] = {self.entry, self.exit}
        self._loop_stack: list[tuple[JavaCFGNode, JavaCFGNode]] = []
        # Unlabeled ``break`` targets: loops push their header,
        # switches push their join node — Java's break exits the
        # innermost of EITHER, unlike continue which is loop-only.
        self._break_targets: list[JavaCFGNode] = []
        # Ambient catch entries for liberal try-edge wiring.
        self._catch_entry_stack: list[list[JavaCFGNode]] = []
        # Enclosing ``finally`` frames for liberal abrupt-completion
        # wiring: every statement that may complete abruptly
        # (exception, return, throw, break, continue) gets an edge
        # into each enclosing finally's entry node, and the finally's
        # tails get edges to the abrupt completions' targets. Missing
        # any of these edges is the false-suppression direction: the
        # only modelled path into the finally would be the try body's
        # normal tail, so a sanitizer on that tail would look like a
        # cut vertex over a sink inside (or after) the finally that
        # real exceptional flow reaches unsanitized.
        self._finally_frames: list[_FinallyFrame] = []
        self._dedupe_counter = 0
        # (cond_node, disc_ts_node, [(entry, label_nodes, is_default)],
        #  join_node) per modelled switch — consumed by the post-build
        # constant-discriminant refinement.
        self._switch_records: list[tuple] = []
        # (cond_node, cond_ts_node, catch_succ_snapshot,
        #  then_entries, else_entries, has_alt) per modelled if —
        # consumed by the post-build constant-condition refinement.
        self._if_records: list[tuple] = []
        # Explicit condition true-entry / false-exit roles. Only a closed
        # literal predicate may refine these; no loop-variable invariance.
        self._loop_records: list[tuple] = []
        self.build_notes: list[str] = []

    # ----- plumbing -----

    def _link(self, src, dst) -> None:
        self._adjacency.setdefault(src, []).append(dst)

    def _link_many(self, srcs, dst) -> None:
        for s in srcs:
            self._link(s, dst)

    def _make_node(self, *, lineno, label, calls=frozenset(),
                   defs=frozenset(), uses=frozenset(), call_sites=(),
                   may_escape: bool=False) -> JavaCFGNode:
        node = JavaCFGNode(
            kind="stmt", lineno=lineno, label=label, calls=calls,
            defs=defs, uses=uses, call_sites=call_sites,
            may_escape=may_escape,
        )
        if node in self._adjacency or node in self._node_seen:
            self._dedupe_counter += 1
            node = JavaCFGNode(
                kind="stmt", lineno=lineno,
                label=f"{label} #{self._dedupe_counter}", calls=calls,
                defs=defs, uses=uses, call_sites=call_sites,
                may_escape=may_escape,
            )
        self._all_nodes.append(node)
        self._node_seen.add(node)
        return node

    def _short_label(self, n) -> str:
        text = _node_text(n).split("\n", 1)[0].strip()  # line-model: display label slice; strip() drops any trailing \r
        return text[:60] + ("…" if len(text) > 60 else "")

    def _escapes(self, n) -> bool:
        """Alias-conservatism stamp for one payload subtree: the
        structural escapes (array access, field store, arraycopy)
        plus any embedded/direct store no in-scope preceding
        declarator vouches for — a bare-name FIELD write any
        interleaved call can rewrite (the value gate demotes
        SUPPRESS → CANDIDATE_ONLY on may_escape paths)."""
        if _subtree_may_escape(n, self.resolver):
            return True
        return any(
            not self._local_scopes.vouches(name, byte)
            for name, byte in _embedded_store_sites(n)
        )

    def _ambient_catch_link(self, node: JavaCFGNode) -> None:
        """Liberal try-edge: any statement inside a try body may
        transfer to each enclosing catch handler, and an exception
        (caught or not) runs each enclosing ``finally`` — so the
        statement also gets an edge into every open finally frame."""
        for handlers in self._catch_entry_stack:
            for h in handlers:
                self._link(node, h)
        self._ambient_finally_link(node)

    def _ambient_finally_link(self, node: JavaCFGNode) -> None:
        """Liberal abrupt-completion edge: a statement that may leave
        its ``try`` abruptly (exception, return, throw, break,
        continue) transfers control into each enclosing finally."""
        for frame in self._finally_frames:
            self._link(node, frame.entry)

    def _finally_route(self, node: JavaCFGNode, target: JavaCFGNode) -> None:
        """Route a jump (break/continue, or break-to-exit fallback)
        through every open finally: the jump node flows into each
        frame's entry, and each frame records the jump's real target
        so its tails are wired onward when the finally body is built.
        ``return`` / ``throw`` need no recording — the finally tails
        are always wired to the method exit."""
        for frame in self._finally_frames:
            self._link(node, frame.entry)
            frame.jump_targets.append(target)

    # ----- statements -----

    def _build_stmts(self, body, incoming):
        if isinstance(body, list):
            stmts = body
        elif body.type in (_BLOCK, _CTOR_BODY):
            stmts = [c for c in body.children if c.is_named]
        else:
            return self._build_stmt(body, incoming)
        cursor = incoming
        for stmt in stmts:
            cursor = self._build_stmt(stmt, cursor)
        return cursor

    def _build_stmt(self, stmt: Node, incoming):
        t = stmt.type
        if t == "assert_statement":
            # With assertions disabled neither condition nor detail executes.
            # A mandatory GEN/KILL payload can erase a real reaching def;
            # there is no assertion-mode/optional-evaluation model here.
            raise _RefusedConstruct("assertion enablement")
        # Statement-position switch is modelled; expression_statement-
        # wrapped switch is the same statement position in older
        # grammars. Value-position switch still refuses via the
        # _REFUSED_NODE_TYPES check below / _subtree_has_refused.
        if t in _SWITCH_TYPES:
            return self._build_switch(stmt, incoming)
        if t == _EXPR_STMT:
            inner = next((c for c in stmt.children if c.is_named), None)
            if inner is not None and inner.type in _SWITCH_TYPES:
                return self._build_switch(inner, incoming)
        if t in _REFUSED_NODE_TYPES:
            raise _RefusedConstruct(t)
        if t == _IF:
            return self._build_if(stmt, incoming)
        if t == _WHILE:
            return self._build_while(stmt, incoming)
        if t == _FOR:
            return self._build_for(stmt, incoming)
        if t == _ENHANCED_FOR:
            return self._build_enhanced_for(stmt, incoming)
        if t == _DO:
            return self._build_do(stmt, incoming)
        if t in (_TRY, _TRY_WITH_RES):
            return self._build_try(stmt, incoming)
        if t == _RETURN:
            node = self._straight_node(stmt)
            self._link_many(incoming, node)
            self._ambient_catch_link(node)
            self._link(node, self.exit)
            return []
        if t == _THROW:
            node = self._straight_node(stmt)
            self._link_many(incoming, node)
            self._ambient_catch_link(node)
            self._link(node, self.exit)
            return []
        if t == _BREAK:
            return self._build_break(stmt, incoming)
        if t == _CONTINUE:
            return self._build_continue(stmt, incoming)
        if t == _LABELED:
            # Labeled statements pair with labeled break/continue —
            # refused for soundness (see module docstring).
            raise _RefusedConstruct(_LABELED)
        if t == _SYNCHRONIZED:
            return self._build_synchronized(stmt, incoming)
        if t == _BLOCK:
            return self._build_stmts(stmt, incoming)
        node = self._straight_node(stmt)
        self._link_many(incoming, node)
        self._ambient_catch_link(node)
        return [node]

    def _straight_node(self, stmt: Node) -> JavaCFGNode:
        if _subtree_has_refused(stmt):
            raise _RefusedConstruct(stmt.type)
        t = stmt.type
        if t == _LOCAL_VAR_DECL:
            calls, defs, uses, css = _payload_from_local_var_decl(
                stmt, self.resolver)
        elif t == _EXPR_STMT:
            inner = next((c for c in stmt.children if c.is_named), None)
            if inner is not None and inner.type == _ASSIGNMENT:
                calls, defs, uses, css = _payload_from_assignment(
                    inner, self.resolver, self._local_scopes)
            elif inner is not None and inner.type == _UPDATE:
                calls, defs, uses, css = _payload_from_subtree(
                    inner, self.resolver)
            else:
                calls, defs, uses, css = _payload_from_subtree(
                    inner, self.resolver)
        else:
            calls, defs, uses, css = _payload_from_subtree(
                stmt, self.resolver)
        return self._make_node(
            lineno=stmt.start_point[0] + 1,
            label=self._short_label(stmt),
            calls=calls, defs=defs, uses=uses, call_sites=css,
            may_escape=self._escapes(stmt),
        )

    def _cond_node(self, stmt: Node, prefix: str) -> JavaCFGNode:
        cond = stmt.child_by_field_name("condition")
        if _subtree_has_refused(cond):
            msg = "condition"
            raise _RefusedConstruct(msg)
        calls, defs, uses, css = _payload_from_subtree(cond, self.resolver)
        return self._make_node(
            lineno=stmt.start_point[0] + 1,
            label=f"{prefix} {self._short_label(cond)}" if cond is not None
            else prefix,
            calls=calls, defs=defs, uses=uses, call_sites=css,
            may_escape=self._escapes(cond),
        )

    def _build_synchronized(self, stmt: Node, incoming):
        """The lock expression evaluates BEFORE the body runs, so it
        is a payload-bearing node like any condition: an embedded
        store in it (``synchronized (clean = taint(x)) {…}``) is a
        definer reaching-defs must see — invisible, it lets the value
        gate's exclusivity proof hold falsely over a live re-taint —
        and a refused construct in it (``synchronized
        (locks.computeIfAbsent(k, key -> …))``) must refuse the build
        like every other expression payload."""
        body = stmt.child_by_field_name("body")
        lock = next(
            (c for c in stmt.children
             if c.is_named and c.type == _PARENS),
            None,
        )
        if lock is None:
            # Malformed / lock-less parse shape: nothing to payload.
            return self._build_stmts(body, incoming) \
                if body is not None else incoming
        if _subtree_has_refused(lock):
            msg = "synchronized lock expression"
            raise _RefusedConstruct(msg)
        calls, defs, uses, css = _payload_from_subtree(lock, self.resolver)
        node = self._make_node(
            lineno=stmt.start_point[0] + 1,
            label=f"synchronized {self._short_label(lock)}",
            calls=calls, defs=defs, uses=uses, call_sites=css,
            may_escape=self._escapes(lock),
        )
        self._link_many(incoming, node)
        self._ambient_catch_link(node)
        return self._build_stmts(body, [node]) if body is not None \
            else [node]

    def _build_if(self, stmt: Node, incoming):
        cond_node = self._cond_node(stmt, "if")
        self._link_many(incoming, cond_node)
        self._ambient_catch_link(cond_node)
        # Successor snapshots bracket each branch build so the
        # refinement can tell branch-entry edges apart from the
        # ambient catch edges (never prunable — the condition itself
        # may throw) and the caller-added fall-through edge.
        base_succ = tuple(self._adjacency.get(cond_node, ()))
        conseq = stmt.child_by_field_name("consequence")
        alt = stmt.child_by_field_name("alternative")
        then_out = self._build_stmts(conseq, [cond_node]) \
            if conseq is not None else [cond_node]
        after_then = tuple(self._adjacency.get(cond_node, ()))
        else_out = self._build_stmts(alt, [cond_node]) \
            if alt is not None else [cond_node]
        after_else = tuple(self._adjacency.get(cond_node, ()))
        then_entries = frozenset(after_then) - frozenset(base_succ)
        else_entries = frozenset(after_else) - frozenset(after_then)
        self._if_records.append((
            cond_node, stmt.child_by_field_name("condition"),
            frozenset(base_succ), then_entries, else_entries,
            alt is not None,
        ))
        return then_out + else_out

    def _build_while(self, stmt: Node, incoming):
        header = self._cond_node(stmt, "while")
        self._link_many(incoming, header)
        self._ambient_catch_link(header)
        after = self._make_node(lineno=-1, label="while-join")
        base_succ = frozenset(self._adjacency.get(header, ()))
        self._loop_stack.append((after, header))
        self._break_targets.append(after)
        body = stmt.child_by_field_name("body")
        body_out = self._build_stmts(body, [header]) \
            if body is not None else []
        for tail in body_out:
            self._link(tail, header)
        # A break bypasses the condition: re-evaluating an embedded store
        # there would kill a real loop-body definition before post-loop code.
        # Keep the ordinary body edge before the liberal condition exit.
        true_entries = frozenset(self._adjacency.get(header, ())) - base_succ
        self._link(header, after)
        self._loop_records.append((header, stmt.child_by_field_name("condition"),
                                   true_entries, after, base_succ))
        self._loop_stack.pop()
        self._break_targets.pop()
        return [after]

    def _build_do(self, stmt: Node, incoming):
        # ``do body while (cond)`` — a synthetic loop-head node makes
        # the second-iteration back edge representable: incoming →
        # head → body… → cond → head (back edge) and cond → after.
        # Without the head→body path via the back edge, paths where
        # taint flows on iteration ≥2 would be missing from the graph
        # — a missing path is the unsound direction for the cut.
        head = self._make_node(
            lineno=stmt.start_point[0] + 1, label="do",
        )
        self._link_many(incoming, head)
        self._ambient_catch_link(head)
        header = self._cond_node(stmt, "do-while")
        # ``continue`` in a do-while transfers to the CONDITION (JLS
        # 14.16), not the body entry: continue → header → exit is a
        # real path that skips the rest of the body. Targeting the
        # head instead forced every modelled continue path back
        # through the whole body, hiding the "sanitizer skipped via
        # continue" route — a missing path, the unsound direction for
        # the vertex cut. The C/C++ leg already targets the condition.
        #
        # ``break`` transfers past the WHOLE do statement (JLS 14.15)
        # — the tail condition is never evaluated on that path.
        # Targeting the condition instead made it falsely DOMINATE
        # post-loop code, and dominance consumers (SMT branch-guard
        # collection) then asserted the condition at sinks reached
        # via break — a guard the code does not have. break targets
        # a payload-free after-loop join instead; the condition's
        # normal exit joins there too, so dominance survives exactly
        # when no break can bypass the test.
        after = self._make_node(
            lineno=stmt.end_point[0] + 1, label="do-while-join",
        )
        self._loop_stack.append((header, header))
        self._break_targets.append(after)
        body = stmt.child_by_field_name("body")
        body_out = self._build_stmts(body, [head]) \
            if body is not None else [head]
        self._loop_stack.pop()
        self._break_targets.pop()
        self._link_many(body_out, header)
        self._ambient_catch_link(header)
        base_succ = frozenset(self._adjacency.get(header, ()))
        self._link(header, head)
        self._link(header, after)
        self._loop_records.append((header, stmt.child_by_field_name("condition"),
                                   frozenset({head}), after, base_succ))
        return [after]

    def _build_for(self, stmt: Node, incoming):
        cursor = incoming
        for init in stmt.children_by_field_name("init"):
            init_node = self._straight_node(init)
            self._link_many(cursor, init_node)
            self._ambient_catch_link(init_node)
            cursor = [init_node]
        header = self._cond_node(stmt, "for")
        self._link_many(cursor, header)
        self._ambient_catch_link(header)
        after = self._make_node(lineno=-1, label="for-join")
        base_succ = frozenset(self._adjacency.get(header, ()))
        # Continue executes every update, in source order, before the
        # condition is re-tested. Preallocate that target before the body.
        updates = [self._straight_node(update)
                   for update in stmt.children_by_field_name("update")]
        for index, update in enumerate(updates):
            self._ambient_catch_link(update)
            self._link(update, updates[index + 1] if index + 1 < len(updates) else header)
        continue_target = updates[0] if updates else header
        self._loop_stack.append((after, continue_target))
        self._break_targets.append(after)
        body = stmt.child_by_field_name("body")
        body_out = self._build_stmts(body, [header]) \
            if body is not None else [header]
        self._link_many(body_out, continue_target)
        # Keep the normal body edge before the exit edge for legacy
        # condition-model consumers, including same-line loop bodies.
        if stmt.child_by_field_name("condition") is not None:
            true_entries = frozenset(self._adjacency.get(header, ())) - base_succ
            self._link(header, after)
            self._loop_records.append((header, stmt.child_by_field_name("condition"),
                                       true_entries, after, base_succ))
        self._loop_stack.pop()
        self._break_targets.pop()
        return [after]

    def _build_enhanced_for(self, stmt: Node, incoming):
        # ``for (T i : expr) body`` — header defines the induction
        # variable and uses the iterable.
        name_node = stmt.child_by_field_name("name")
        value = stmt.child_by_field_name("value")
        if _subtree_has_refused(value):
            msg = "enhanced_for value"
            raise _RefusedConstruct(msg)
        var = _node_text(name_node) if name_node is not None else None
        calls, embedded_defs, uses, css = _payload_from_subtree(
            value, self.resolver)
        # The iterable expression executes once on loop entry. Its stores
        # must not kill loop-carried definitions again on continue/backedges.
        iterable = self._make_node(
            lineno=value.start_point[0] + 1 if value is not None else stmt.start_point[0] + 1,
            label=f"for iterable : {self._short_label(value)}",
            calls=calls,
            defs=embedded_defs,
            uses=uses, call_sites=css,
            may_escape=self._escapes(value),
        )
        self._link_many(incoming, iterable)
        self._ambient_catch_link(iterable)
        # Repeated iteration is deliberately abstract: no invented iterator
        # calls or source expressions. Only the iteration variable is written.
        header = self._make_node(
            lineno=stmt.start_point[0] + 1,
            label=f"for {var} : {self._short_label(value)}",
            defs=frozenset({var}) if var else frozenset(),
        )
        self._link(iterable, header)
        self._ambient_catch_link(header)
        self._loop_stack.append((header, header))
        self._break_targets.append(header)
        body = stmt.child_by_field_name("body")
        body_out = self._build_stmts(body, [header]) \
            if body is not None else []
        for tail in body_out:
            self._link(tail, header)
        self._loop_stack.pop()
        self._break_targets.pop()
        return [header]

    def _build_try(self, stmt: Node, incoming):
        catches = [c for c in stmt.children if c.type == "catch_clause"]
        finally_clause = next(
            (c for c in stmt.children if c.type == "finally_clause"), None)
        fbody = None
        if finally_clause is not None:
            fbody = next(
                (c for c in finally_clause.children if c.type == _BLOCK),
                None,
            )
        # Open the finally frame FIRST: resource acquisition, try-body
        # statements, catch bodies, and abrupt completions inside any
        # of them all run the finally on their way out, so every node
        # built while the frame is open needs its liberal edge into
        # the finally entry. The entry node is synthetic (payload-free,
        # lineno -1 like the other join nodes) so it never collides
        # with line-keyed consumers.
        finally_frame: _FinallyFrame | None = None
        if fbody is not None:
            finally_frame = _FinallyFrame(
                entry=self._make_node(lineno=-1, label="finally-entry"),
                jump_targets=[],
            )
            self._finally_frames.append(finally_frame)
        # Catch entry nodes first, so try-body statements can link.
        catch_entries: list[JavaCFGNode] = []
        for cl in catches:
            param = next(
                (c for c in cl.children if c.type == "catch_formal_parameter"),
                None,
            )
            exc_name = None
            if param is not None:
                idents = [c for c in param.children if c.type == _IDENT]
                exc_name = _node_text(idents[-1]) if idents else None
            entry = self._make_node(
                lineno=cl.start_point[0] + 1,
                label=f"catch {self._short_label(param)}",
                defs=frozenset({exc_name}) if exc_name else frozenset(),
            )
            catch_entries.append(entry)

        # Resources (try-with-resources) are declarations preceding
        # the body.
        cursor = incoming
        resources = next(
            (c for c in stmt.children if c.type == "resource_specification"),
            None,
        )
        if resources is not None:
            for res in resources.children:
                if res.type == "resource":
                    # Initialization may throw before embedded stores commit.
                    # Keep incoming definitions at the own handlers as well
                    # as the existing post-initializer liberal possibilities.
                    for src in cursor:
                        for handler in catch_entries:
                            self._link(src, handler)
                    node = self._straight_node(res)
                    self._link_many(cursor, node)
                    # Initialization can throw before the resource body runs.
                    # The new try's own catch frame is not pushed yet: retain
                    # its explicit links below AND active enclosing handlers.
                    self._ambient_catch_link(node)
                    for h in catch_entries:
                        self._link(node, h)
                    cursor = [node]

        body = stmt.child_by_field_name("body")
        self._catch_entry_stack.append(catch_entries)
        # Incoming may ALSO reach a catch (the first body statement
        # throws before executing) — liberal edge from each incoming.
        for src in cursor:
            for h in catch_entries:
                self._link(src, h)
        body_out = self._build_stmts(body, cursor) \
            if body is not None else cursor
        self._catch_entry_stack.pop()

        # Catch bodies.
        catch_outs: list[JavaCFGNode] = []
        for cl, entry in zip(catches, catch_entries):
            cbody = cl.child_by_field_name("body")
            outs = self._build_stmts(cbody, [entry]) \
                if cbody is not None else [entry]
            catch_outs.extend(outs)

        join = body_out + catch_outs
        if finally_frame is not None:
            # Close the frame before building the finally body: the
            # finally's own statements must not loop back into this
            # frame's entry (outer frames stay open — an exception
            # thrown FROM a finally does run enclosing finallys).
            self._finally_frames.pop()
            fouts = self._build_stmts(
                fbody, join + [finally_frame.entry])
            # The finally completes three ways and needs an onward
            # edge for each — a missing one hides the real
            # continuation path (false-suppression direction):
            #   * normal completion → the statement after the try
            #     (the returned join);
            #   * an in-flight exception / a return or throw routed
            #     through the finally → method exit;
            #   * a break/continue routed through the finally → that
            #     jump's real target. jump_targets over-approximates
            #     (a jump that stays inside the try records here too);
            #     the extra edges only add paths, which can only make
            #     suppression harder.
            for out in fouts:
                self._link(out, self.exit)
                for tgt in finally_frame.jump_targets:
                    self._link(out, tgt)
            join = fouts
        return join

    def _build_break(self, stmt, incoming):
        if any(c.type == _IDENT for c in stmt.children):
            msg = "labeled break"
            raise _RefusedConstruct(msg)
        node = self._straight_node(stmt)
        self._link_many(incoming, node)
        if not self._break_targets:
            self._finally_route(node, self.exit)
            self._link(node, self.exit)
            return []
        # break exits the innermost loop OR switch. For while/for
        # loops the header stands in for the after-set: break must
        # NOT re-test the condition, but the header was genuinely
        # evaluated on loop entry, so the extra path only adds facts
        # already on every real path (conservative). That argument
        # does NOT hold for do-while — its body precedes the first
        # evaluation, so routing break through the condition would
        # invent condition dominance over post-loop code; do-while
        # therefore pushes its payload-free after-loop join instead.
        # A switch pushes its join node.
        self._finally_route(node, self._break_targets[-1])
        self._link(node, self._break_targets[-1])
        return []

    def _build_continue(self, stmt, incoming):
        if any(c.type == _IDENT for c in stmt.children):
            msg = "labeled continue"
            raise _RefusedConstruct(msg)
        node = self._straight_node(stmt)
        self._link_many(incoming, node)
        if not self._loop_stack:
            self._finally_route(node, self.exit)
            self._link(node, self.exit)
            return []
        self._finally_route(node, self._loop_stack[-1][1])
        self._link(node, self._loop_stack[-1][1])
        return []

    # ----- switch -----

    def _build_switch(self, stmt: Node, incoming):
        """Statement-position switch: classic groups with fall-through
        or arrow rules without; ``break`` targets the join node. The
        condition initially links to EVERY group entry (plus the join
        when no ``default`` exists) — the post-build refinement prunes
        non-selected entries only under a full constant proof."""
        disc = stmt.child_by_field_name("condition")
        body = stmt.child_by_field_name("body")
        if disc is None or body is None:
            msg = "switch shape"
            raise _RefusedConstruct(msg)
        if _subtree_has_refused(disc):
            msg = "switch condition"
            raise _RefusedConstruct(msg)
        # A yield anywhere makes this a value-producing switch body —
        # its result flow is not modelled.
        scan = [body]
        while scan:
            cur = scan.pop()
            if cur.type == _YIELD:
                msg = "switch yield"
                raise _RefusedConstruct(msg)
            scan.extend(c for c in cur.children if c.is_named)
        groups = [c for c in body.children if c.type == _SWITCH_GROUP]
        rules = [c for c in body.children if c.type == _SWITCH_RULE]
        if groups and rules:
            msg = "mixed switch block"
            raise _RefusedConstruct(msg)
        units = groups or rules

        # Parse labels up front so a pattern label refuses before any
        # graph mutation beyond this switch.
        parsed = []
        for u in units:
            labels = [c for c in u.children if c.type == _SWITCH_LABEL]
            if not labels:
                msg = "switch label shape"
                raise _RefusedConstruct(msg)
            exprs: list = []
            is_default = False
            for lab in labels:
                named = [c for c in lab.children if c.is_named]
                if any(c.type in ("pattern", "guard", "type_pattern",
                                  "record_pattern") for c in named):
                    msg = "switch pattern label"
                    raise _RefusedConstruct(msg)
                if not named:
                    is_default = True
                else:
                    exprs.extend(named)
            parsed.append((u, labels, exprs, is_default))

        calls, defs, uses, css = _payload_from_subtree(disc, self.resolver)
        cond_node = self._make_node(
            lineno=stmt.start_point[0] + 1,
            label=f"switch {self._short_label(disc)}",
            calls=calls, defs=defs, uses=uses, call_sites=css,
            may_escape=self._escapes(disc),
        )
        self._link_many(incoming, cond_node)
        self._ambient_catch_link(cond_node)
        join = self._make_node(
            lineno=stmt.end_point[0] + 1, label="switch-end",
        )

        if not units:
            self._link(cond_node, join)
            return [join]

        entries: list[tuple[JavaCFGNode, tuple, bool]] = []
        has_default = False
        prev_tails: list[JavaCFGNode] | None = None
        for u, labels, exprs, is_default in parsed:
            has_default = has_default or is_default
            entry = self._make_node(
                lineno=labels[0].start_point[0] + 1,
                label=self._short_label(labels[0]),
            )
            self._link(cond_node, entry)
            self._ambient_catch_link(entry)
            if prev_tails is not None:
                # Classic fall-through: group N's live tails flow into
                # group N+1's entry. A missing fall-through edge would
                # hide the path where a re-taint after the sanitizing
                # case executes — the false-suppression direction.
                self._link_many(prev_tails, entry)
            stmts = [c for c in u.children
                     if c.is_named and c.type != _SWITCH_LABEL]
            self._break_targets.append(join)
            outs = self._build_stmts(stmts, [entry]) if stmts else [entry]
            self._break_targets.pop()
            if u.type == _SWITCH_RULE:
                self._link_many(outs, join)
                prev_tails = None
            else:
                prev_tails = outs
            entries.append((entry, tuple(exprs), is_default))
        if prev_tails is not None:
            self._link_many(prev_tails, join)
        if not has_default:
            self._link(cond_node, join)
        self._switch_records.append(
            (cond_node, disc, tuple(entries), join, has_default),
        )
        return [join]


def build_java_intraproc_cfg(
    source_text: str,
    function_name: str,
    *,
    line_hint: tuple[int, int] | None = None,
    _ts_tree: "Any | None" = None,
) -> JavaCFG | None:
    """Build the CFG for one Java method / constructor.

    ``line_hint`` — when given, the declaration selected is the
    smallest one with the matching name that SPANS the hint range;
    Java overloads share a name, so name-only selection could pick
    the wrong body. Falls back to the first name match when no
    spanning declaration exists.

    Returns ``None`` when the grammar is missing, the method isn't
    found, or the body contains a refused construct (lambdas, method
    references, anonymous/local classes, switch, labeled jumps) —
    the caller treats ``None`` as resolution failure, never as an
    empty-but-valid graph.

    ``_ts_tree`` — when the caller already holds a tree-sitter tree
    for the same ``source_text``, pass it here to skip the redundant
    ``parser.parse()``.  Internal optimisation for the finding
    resolver (one parse per finding instead of two).
    """
    if java_unicode_unverified(source_text, language="java"):
        logger.debug("%s: Java CFG source mapping unavailable", JAVA_UNICODE_UNVERIFIED)
        return None
    if _ts_tree is not None:
        tree = _ts_tree
    else:
        parser = _get_parser()
        if parser is None:
            return None
        tree = parser.parse(source_text.encode("utf-8", errors="replace"))
    root = tree.root_node

    candidates = []
    stack = [root]
    while stack:
        cur = stack.pop()
        if cur.type in (_METHOD_DECL, _CTOR_DECL) \
                and _method_name(cur) == function_name:
            candidates.append(cur)
        stack.extend(c for c in cur.children if c.is_named)
    if not candidates:
        return None
    decl = None
    if line_hint is not None:
        lo, hi = min(line_hint), max(line_hint)
        spanning = [
            d for d in candidates
            if d.start_point[0] + 1 <= lo and hi <= d.end_point[0] + 1
        ]
        if spanning:
            spanning.sort(key=lambda d: d.end_point[0] - d.start_point[0])
            decl = spanning[0]
    if decl is None:
        candidates.sort(key=lambda d: d.start_point[0])
        decl = candidates[0]

    body = decl.child_by_field_name("body")
    if body is None:
        return None

    type_imports, static_imports = build_import_map(root)
    method_scopes = _declared_local_scopes(decl)
    resolver = _NameResolver(type_imports, static_imports,
                             local_scopes=method_scopes,
                             file_method_names=_file_method_names(root),
                             type_shadows=_file_type_shadow_names(root))
    builder = _JavaCFGBuilder(function_name, "<memory>", resolver,
                              local_scopes=method_scopes)
    try:
        tails = builder._build_stmts(body, [builder.entry])
    except _RefusedConstruct as rc:
        logger.debug(
            "java CFG refused for %s: unsupported construct %s",
            function_name, rc,
        )
        return None
    builder._link_many(tails, builder.exit)

    pruned: set[tuple[JavaCFGNode, JavaCFGNode]] = set()
    notes: list[str] = list(builder.build_notes)
    substrate = None
    if builder._switch_records or builder._if_records or builder._loop_records:
        try:
            substrate = _refinement_substrate(
                builder, source_text, _method_params(decl),
            )
        except Exception:  # noqa: BLE001 — refinement is an optimisation;
            logger.debug("refinement substrate failed for %s",
                         function_name, exc_info=True)
            substrate = None
    if builder._switch_records and substrate is not None:
        try:
            pruned, refine_notes = _refine_constant_switches(
                builder, substrate,
            )
            notes.extend(refine_notes)
        except Exception:  # noqa: BLE001 — refinement is an optimisation;
            # failure keeps every edge (sound) and is recorded.
            logger.debug("switch refinement failed for %s",
                         function_name, exc_info=True)
            pruned = set()
            notes.append("switch:refine-error")
    if builder._if_records and substrate is not None:
        try:
            if_pruned, if_notes = _refine_constant_ifs(
                builder, substrate, pruned,
            )
            pruned = pruned | if_pruned
            notes.extend(if_notes)
        except Exception:  # noqa: BLE001 — same posture as switches:
            # an if-refinement failure keeps the if edges (sound)
            # without disturbing any switch pruning already proven.
            logger.debug("if refinement failed for %s",
                         function_name, exc_info=True)
            notes.append("if:refine-error")

    if builder._loop_records and substrate is not None:
        try:
            loop_pruned, loop_notes = _refine_literal_loops(
                builder, substrate, root, source_text,
            )
            pruned |= loop_pruned
            notes.extend(loop_notes)
        except Exception:  # noqa: BLE001 — no proof keeps every loop edge
            logger.debug("loop refinement failed for %s", function_name,
                         exc_info=True)
            notes.append("loop:refine-error")

    adjacency = {
        n: tuple(d for d in dsts if (n, d) not in pruned)
        for n, dsts in builder._adjacency.items()
    }
    return JavaCFG(
        function_name=function_name,
        file_path="<memory>",
        language="java",
        entry_node=builder.entry,
        exit_node=builder.exit,
        _nodes=tuple(builder._all_nodes),
        _adjacency=adjacency,
        params=_method_params(decl),
        build_notes=tuple(notes),
    )


def _refinement_substrate(
    builder: _JavaCFGBuilder,
    source_text: str,
    params: tuple[str, ...],
) -> tuple[Any, Any, Any, Any]:
    """Shared proof substrate for the post-build branch refinements:
    (interim unpruned CFG, its reaching defs, the constant index, the
    optional table resolver). Computed once — the switch and if
    refiners must read the SAME unpruned-graph oracle (more reaching
    defs = more chances to refuse — conservative)."""
    from core.analysis.const_fold_java import JavaConstIndex
    from core.analysis.dataflow import reaching_defs

    n_lines = source_text.count("\n") + 1
    index = JavaConstIndex(source_text, (1, n_lines))
    try:
        from core.analysis.value_set_java import build_table_resolver
        table_resolver = build_table_resolver(source_text, (1, n_lines))
    except Exception:  # noqa: BLE001 — table support is optional
        table_resolver = None
    interim = JavaCFG(
        function_name=builder.function_name,
        file_path=builder.file_path,
        language="java",
        entry_node=builder.entry,
        exit_node=builder.exit,
        _nodes=tuple(builder._all_nodes),
        _adjacency={n: tuple(d) for n, d in builder._adjacency.items()},
        params=params,
    )
    rd = reaching_defs(interim)
    return interim, rd, index, table_resolver


def _refine_constant_switches(
    builder: _JavaCFGBuilder,
    substrate: tuple[Any, Any, Any, Any],
) -> tuple[set[tuple[JavaCFGNode, JavaCFGNode]], list[str]]:
    """Prune condition→group edges of switches whose discriminant and
    every case label fold to compile-time constants.

    The proof runs over the UNPRUNED graph's reaching definitions (more
    reaching defs = more chances to refuse — conservative) using the
    same definition oracle as the constant-definers gate. Anything
    short of a full proof — an unresolvable label, a discriminant that
    refuses, a duplicate match, a non int/string discriminant value —
    keeps every edge and records ``switch:all-branches``.
    """
    from core.analysis.const_fold_java import (
        REFUSE,
        _JavaChar,
        fold_expr,
        fold_expr_at,
    )

    def promoted_switch_value(value):
        # Only the folder's authentic char provenance denotes a Java char;
        # a plain one-character String is still a String switch value.
        if type(value) is _JavaChar:
            if len(value) != 1 or ord(value) > 0xFFFF:
                return REFUSE
            return ord(value)
        return value

    pruned: set[tuple[JavaCFGNode, JavaCFGNode]] = set()
    notes: list[str] = []
    _interim, rd, index, table_resolver = substrate

    def _refuse_names(_name: str, _depth: int):
        return REFUSE

    def _code_point(v: Any) -> int | None:
        """Numeric view of a folded value for Java's numeric switch
        comparison: a char label/discriminant compares by code point
        against int labels (``switch ('a') { case 97: }`` matches).
        bool is excluded (a Java boolean never numerically compares
        in a switch); multi-unit strings have no code point."""
        if isinstance(v, _JavaChar):
            return ord(v) if len(v) == 1 else None
        if isinstance(v, int) and not isinstance(v, bool):
            return v
        return None

    def _label_match(lv: Any, dv: Any) -> bool | None:
        """True/False when the comparison is modelled; None when the
        label/discriminant kinds are incomparable in the value model
        (e.g. String vs char) — the caller must then refuse the whole
        resolution: guessing "no match" would select ``default`` and
        PRUNE the genuinely-taken case edge (the false-suppression
        direction)."""
        if type(lv) is type(dv):
            return lv == dv
        lc, dc = _code_point(lv), _code_point(dv)
        if lc is not None and dc is not None:
            return lc == dc
        return None

    for cond_node, disc, entries, _join, _has_default in \
            builder._switch_records:
        label_vals: list[list] = []
        ok = True
        for _entry, exprs, _is_default in entries:
            vals = []
            for e in exprs:
                # Labels fold literal-only: Java constant-variable
                # labels (``case MY_CONST:``) refuse — resolving them
                # against field initializers is out of scope.
                v = promoted_switch_value(fold_expr(e, _refuse_names))
                if v is REFUSE:
                    ok = False
                    break
                vals.append(v)
            if not ok:
                break
            label_vals.append(vals)
        if not ok:
            notes.append("switch:all-branches")
            continue
        dv = promoted_switch_value(fold_expr_at(
            rd, cond_node, disc, index, array_resolver=table_resolver))
        if dv is REFUSE or isinstance(dv, bool) or dv is None \
                or not isinstance(dv, (int, str)):
            notes.append("switch:all-branches")
            continue
        selected = None
        duplicate = False
        incomparable = False
        for (entry, _exprs, _is_default), vals in zip(entries, label_vals):
            for lv in vals:
                matched = _label_match(lv, dv)
                if matched is None:
                    incomparable = True
                    break
                if matched:
                    if selected is not None and selected is not entry:
                        duplicate = True
                    selected = entry
            if incomparable:
                break
        if duplicate or incomparable:
            notes.append("switch:all-branches")
            continue
        if selected is None:
            selected = next(
                (e for e, _x, d in entries if d), None,
            )
        for entry, _exprs, _is_default in entries:
            if entry is not selected:
                pruned.add((cond_node, entry))
        # No match and no default: control falls straight to the join —
        # the cond→join edge already exists (has_default is False).
        notes.append("switch:constant-resolved")
    return pruned, notes


def _refine_constant_ifs(
    builder: _JavaCFGBuilder,
    substrate: tuple[Any, Any, Any, Any],
    already_pruned: set[tuple[JavaCFGNode, JavaCFGNode]],
) -> tuple[set[tuple[JavaCFGNode, JavaCFGNode]], list[str]]:
    """Prune the dead branch of ``if`` statements whose condition
    folds to a compile-time BOOLEAN — the statement-level analog of
    the dead-branch ternary and of ``switch`` constant resolution.

    Same edge-removal semantics as the switch refiner: pruning only
    deletes condition→branch edges in the final adjacency, and the
    reaching-defs reachability restriction (core.analysis.dataflow)
    then excludes the whole dead region from the fixpoint, so its
    definitions cannot leak back through residual join edges.

    Full-proof rules (anything less keeps every edge, note
    ``if:all-branches``):

    * the condition must fold to a strict :class:`bool` under the
      VALUE-ONLY contract — the TAINT_FREE tier is not enabled, so a
      taint-free-but-unknown-valued condition reads as REFUSE and can
      never prune (an unknown value selects an unknown branch);
    * ambient catch edges (snapshotted before the branches were
      built) are never pruning candidates — condition evaluation may
      itself throw;
    * the no-else / empty-else skip edge (condition → join) is pruned
      on a True condition only when the then-branch has entry edges
      of its own AND the join target keeps at least one other
      predecessor under the pruning decided so far — a then-branch
      that never rejoins (return/throw tails) keeps the skip edge as
      a sound over-approximation rather than disconnecting the
      region downstream.
    """
    from core.analysis.const_fold_java import REFUSE, fold_expr_at

    _interim, rd, index, table_resolver = substrate
    pruned: set[tuple[JavaCFGNode, JavaCFGNode]] = set()
    notes: list[str] = []

    # Predecessor map over the adjacency as pruned SO FAR (switch
    # refinement first, then each if handled by this loop): the join
    # guard must not count an edge that an earlier proof already
    # removed — counting a removed edge as a surviving predecessor
    # would let the skip-edge prune disconnect the join's region
    # (a missing-path hazard, the false-suppression direction), so
    # ``combined`` and ``preds`` are updated as the loop commits
    # each if's local prune set.
    combined: set[tuple[JavaCFGNode, JavaCFGNode]] = set(already_pruned)
    preds: dict[JavaCFGNode, set[JavaCFGNode]] = {}
    for n, dsts in builder._adjacency.items():
        for d in dsts:
            if (n, d) in combined:
                continue
            preds.setdefault(d, set()).add(n)

    for (cond_node, cond_expr, base_succ, then_entries,
         else_entries, has_alt) in builder._if_records:
        if cond_expr is None:
            notes.append("if:all-branches")
            continue
        val = fold_expr_at(rd, cond_node, cond_expr, index,
                           array_resolver=table_resolver)
        if val is REFUSE or not isinstance(val, bool):
            notes.append("if:all-branches")
            continue
        local: set[tuple[JavaCFGNode, JavaCFGNode]] = set()
        if val:
            for e in else_entries:
                local.add((cond_node, e))
            if then_entries and (not has_alt or not else_entries):
                succ_now = [
                    d for d in builder._adjacency.get(cond_node, ())
                    if (cond_node, d) not in combined
                ]
                skip_edges = (
                    set(succ_now) - set(base_succ)
                    - set(then_entries) - set(else_entries)
                )
                for f in skip_edges:
                    if preds.get(f, set()) - {cond_node}:
                        local.add((cond_node, f))
        else:
            for t in then_entries:
                local.add((cond_node, t))
        if local:
            pruned |= local
            combined |= local
            for n, d in local:
                nset = preds.get(d)
                if nset is not None:
                    nset.discard(n)
            notes.append("if:constant-resolved")
        else:
            notes.append("if:all-branches")
    return pruned, notes


def _refine_literal_loops(builder, substrate, root, source_text):
    """Refine only source-closed literal predicates, never a loop invariant.

    Existing reaching-defs entry reachability excludes dead body/update GEN
    after these condition edges are removed. Break/continue/ambient catch
    edges are not pruning candidates; do-body entry is never pruned.
    """
    from core.analysis.const_fold_java import REFUSE, fold_expr_at

    _interim, rd, index, _tables = substrate
    pruned = set()
    notes = []
    source_ok = (index.ok and root.type == "program" and not root.has_error
                 and root.start_byte == 0 and root.end_byte <= 65536)
    if source_ok:
        raw = root.text
        source_ok = (isinstance(raw, bytes) and raw == source_text.encode("utf-8")
                     and b"\\u" not in raw
                     and all(byte in (9, 10, 13) or 32 <= byte <= 126 for byte in raw))

    def literal_string(node):
        for _ in range(64):
            if node is None or node.has_error:
                return False
            if node.type == "string_literal":
                return True
            if node.type != "parenthesized_expression":
                return False
            children = node.named_children
            if len(children) != 1:
                return False
            node = children[0]
        return False

    def closed(expr):
        if not source_ok or expr is None or expr.has_error:
            return False
        owner = expr
        for _ in range(64):
            if owner.parent is None:
                break
            owner = owner.parent
        else:
            return False
        if owner != root:
            return False
        stack = [expr]
        visited = 0
        allowed = {"parenthesized_expression", "true", "false", "decimal_integer_literal",
                   "hex_integer_literal", "octal_integer_literal", "binary_integer_literal",
                   "character_literal", "string_literal", "string_fragment", "escape_sequence",
                   "binary_expression", "unary_expression", "ternary_expression"}
        while stack:
            node = stack.pop()
            visited += 1
            if node.has_error or visited > 256:
                return False
            if node.type == "method_invocation":
                name = node.child_by_field_name("name")
                obj = node.child_by_field_name("object")
                args = node.child_by_field_name("arguments")
                if name is None or name.text != b"equals" or not literal_string(obj) or args is None:
                    return False
                actual = [child for child in args.named_children
                          if child.type not in {"line_comment", "block_comment"}]
                if len(actual) != 1 or not literal_string(actual[0]):
                    return False
                stack.extend((obj, actual[0]))
                continue
            if node.type not in allowed:
                return False
            children = [child for child in node.named_children
                        if child.type not in {"line_comment", "block_comment"}]
            if len(children) > 256 - visited - len(stack):
                return False
            stack.extend(children)
        return True

    for header, expr, true_entries, after, ambient in builder._loop_records:
        if not closed(expr):
            notes.append("loop:all-branches")
            continue
        value = fold_expr_at(rd, header, expr, index)
        if value is REFUSE or type(value) is not bool:
            notes.append("loop:all-branches")
            continue
        candidates = {after} if value else set(true_entries)
        local = {(header, target) for target in candidates
                 if target not in ambient and target in builder._adjacency.get(header, ())}
        if local:
            pruned |= local
            notes.append("loop:literal-constant")
        else:
            notes.append("loop:all-branches")
    return pruned, notes


__all__ = [
    "JavaCFG",
    "JavaCFGNode",
    "build_import_map",
    "build_java_intraproc_cfg",
    "find_enclosing_method",
]
