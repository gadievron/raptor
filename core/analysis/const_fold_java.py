"""Bounded compile-time constant folding for the Java value gate.

Answers ONE question for the sanitizer-cut gate: does every reaching
definition of the sink argument assign a compile-time constant? When
it does, the value consumed at the sink cannot carry taint regardless
of any sanitizer — the OWASP-Benchmark-style dead-branch ternary
(``bar = (7 * 18) + num > 200 ? "constant" : tainted``) is the
canonical shape: the condition folds over literal-only reaching
definitions, the constant branch is selected, and the tainted branch
is provably dead.

Soundness posture (refusal-first, mirroring the Java CFG builder):

* The expression grammar is a closed allowlist — integer / string /
  boolean / char / null literals, parentheses, unary ``-`` / ``!``,
  integer ``+ - * / %`` (division and modulo refuse a zero divisor
  rather than guessing), string ``+`` concatenation, comparisons,
  ``== !=`` (only where Java's runtime semantics are a VALUE
  comparison — see :func:`_eq_semantics_are_value`; String and
  possibly-boxed operands refuse), ``&& ||``, and the ternary
  (folded only when its condition folds to a boolean). Casts,
  method calls, field and array accesses, and every other node
  type refuse.
* Identifiers resolve through the caller-supplied reaching-defs
  oracle: every reaching definition of the name at that point must
  itself fold, and all of them must fold to the SAME value —
  disagreeing constants refuse (the branch taken is unknown).
* Java locals cannot be aliased (no address-of), so a local whose
  every reaching definition folds is genuinely constant at the use;
  array elements and fields CAN alias. Qualified stores (``obj.f =``,
  ``a[i] =``) refuse structurally — not a ``name = expr`` shape —
  and BARE-NAME field stores (``data = "x";`` with no local
  ``data``, legal Java for a field of the enclosing class) refuse
  by scope: the index only serves identifier-LHS definitions whose
  name is a declared local/parameter of the enclosing method-like
  scope, because a field's value can be rewritten by any
  interleaved call the reaching-defs oracle cannot see.
* Recursion is bounded (depth cap, visited set) — cyclic definitions
  refuse.

Integer semantics are Python's, not Java's: values whose magnitude
exceeds 31-bit two's-complement range refuse rather than model
wraparound (a folded comparison near overflow would otherwise be
wrong in exactly the false-suppression direction).
"""

from __future__ import annotations

from typing import Any, cast

from core.analysis.threat_model_java import (
    NON_SOURCE_JVM_CONSTANT_FIELDS,
    NON_SOURCE_SYSTEM_READS,
)
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tree_sitter import Node



_MAX_DEPTH = 8
_INT_MIN = -(2 ** 31)
_INT_MAX = 2 ** 31 - 1

class _JavaChar(str):
    """A folded UTF-16 character, distinct from a Java String value."""


def _fold_basic_escaped_literal(node, quote: str) -> Any:
    """Closed basic and octal Java escapes; no Unicode preprocessing.

    This scanner consumes source spelling once. It never interprets decoded
    backslashes again, and intentionally refuses every raw Unicode-escape
    introducer, including spellings Java might make ineligible.
    """
    raw = node.text.decode()
    if node.has_error or len(raw) < 2 or raw[0] != quote or raw[-1] != quote:
        return _REFUSE
    if raw.startswith('"""') or "\\u" in raw:
        return _REFUSE
    escapes = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r",
               '"': '"', "'": "'", "\\": "\\"}
    body = raw[1:-1]
    result: list[str] = []
    i = 0
    while i < len(body):
        ch = body[i]
        if ch in ("\r", "\n", quote):
            return _REFUSE
        if ch == "\\":
            i += 1
            if i == len(body):
                return _REFUSE
            if "0" <= body[i] <= "7":
                # Java allows a third octal digit only after 0..3.
                # Consume source digits once; decoded backslashes stay data.
                start = i
                limit = 3 if body[i] <= "3" else 2
                while (i + 1 < len(body) and i + 1 - start < limit
                       and "0" <= body[i + 1] <= "7"):
                    i += 1
                ch = chr(int(body[start:i + 1], 8))
            elif body[i] in escapes:
                ch = escapes[body[i]]
            else:
                return _REFUSE
        result.append(ch)
        i += 1
    value = "".join(result)
    if quote == "'":
        return _JavaChar(value) if len(value) == 1 and _utf16_faithful(value) else _REFUSE
    return value


def _strip_indent_ascii(text: str) -> Any:
    """Normalize incidental indentation in a closed bounded ASCII String."""
    if type(text) is not str or len(text) > 4096 or not text.isascii():
        return _REFUSE
    whitespace = "\t\n\v\f\r\x1c\x1d\x1e\x1f "
    # Keep the final empty line: a terminal line break opts out of outdenting.
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")  # line-model: line ends are already normalised
    counts = [len(line) - len(line.lstrip(whitespace)) for line in lines]
    margin = min(count for position, (line, count) in enumerate(zip(lines, counts))
                 if position == len(lines) - 1 or line.strip(whitespace))
    return "\n".join(line[margin:].rstrip(whitespace)
                     if line.strip(whitespace) else "" for line in lines)


def _translate_ascii_runtime_escapes(text: str) -> Any:
    """One runtime translation pass, never Java source preprocessing."""
    if not text.isascii() or len(text) > 4096:
        return _REFUSE
    escapes = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r",
               "s": " ", '"': '"', "'": "'", "\\": "\\"}
    result: list[str] = []
    position = 0
    while position < len(text):
        character = text[position]
        position += 1
        if character != "\\":
            result.append(character)
            continue
        if position == len(text):
            return _REFUSE
        character = text[position]
        position += 1
        if character in escapes:
            result.append(escapes[character])
        elif "0" <= character <= "7":
            value = ord(character) - ord("0")
            remaining = 2 if character <= "3" else 1
            while remaining and position < len(text) and "0" <= text[position] <= "7":
                value = value * 8 + ord(text[position]) - ord("0")
                position += 1
                remaining -= 1
            result.append(chr(value))
        elif character == "\n":
            continue
        elif character == "\r":
            if position < len(text) and text[position] == "\n":
                position += 1
        else:
            return _REFUSE
    return "".join(result)


def _fold_zero_margin_text_block(node) -> Any:
    """One closed source layout, not general incidental-indent decoding."""
    if (node.type != "string_literal" or node.has_error or node.has_changes
            or not 7 <= node.end_byte - node.start_byte <= 4103
            or node.end_point[1] != 3):
        return _REFUSE
    root = node
    for _ in range(64):
        if root.parent is None:
            break
        root = root.parent
    else:
        return _REFUSE
    if (root.type != "program" or root.has_error or root.has_changes
            or root.start_byte != 0 or root.end_byte > 65536):
        return _REFUSE
    source = root.text
    if not isinstance(source, bytes) or len(source) != root.end_byte:
        return _REFUSE
    from core.source.java_unicode import java_unicode_unverified

    try:
        if java_unicode_unverified(source.decode("utf-8"), language="java"):
            return _REFUSE
    except UnicodeDecodeError:
        return _REFUSE
    raw = node.text
    if (not isinstance(raw, bytes) or not raw.startswith(b'"""\n')
            or not raw.endswith(b'"""')
            or source[node.start_byte:node.end_byte] != raw):
        return _REFUSE
    body = raw[4:-3]
    if (len(body) > 4096 or (body and not body.endswith(b"\n"))
            or any(byte != 10 and (not 32 <= byte <= 126 or byte in (34, 39, 92))
                   for byte in body)
            or any(line.endswith(b" ") for line in body.split(b"\n"))):
        return _REFUSE
    # Closing margin zero removes no leading indentation. Every admitted
    # line has no trailing whitespace, no escapes, and already uses LF.
    return body.decode("ascii")


def _constant_conversion_is_identity(value: Any, target_type: bytes | None) -> bool:
    """Declared boundaries must stay within the folder's value model."""
    if target_type in (b"float", b"double", b"Character", b"java.lang.Character"):
        # Floating-point and boxed-character conversions are not modelled.
        return False
    if target_type == b"char":
        return isinstance(value, _JavaChar)
    if isinstance(value, _JavaChar):
        return target_type == b"var"
    return True


# Sentinel distinguishing "folds to None (null literal)" from "refuses".
_REFUSE = object()


class _TaintFree:
    """Sentinel: provably attacker-uncontrolled, runtime value unknown
    (JVM constant fields such as ``File.separator`` and JDK class
    constants — NOT environment reads: the threat-model authority
    classifies ``System.getenv``/``getProperty`` as taint sources, the
    b44 stop-ship's root cause).
    Never a usable VALUE — value consumers (switch pruning, weak-name
    matching, danger checks) must never see it, so the fold boundary
    converts it to REFUSE unless the caller opted in. Taint-freedom
    consumers (:func:`definers_all_fold`) opt in: whichever runtime
    value such an expression takes, it carries no caller taint."""

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<TAINT_FREE>"


TAINT_FREE = _TaintFree()

# System reads that may fold taint-free and the JVM constant fields —
# BOTH derived from the shared threat-model authority so this table can
# never contradict the postpass source-kind locator (the b44 stop-ship:
# System.getenv was taint-free here and a taint source there, and
# enforcement suppressed six real Juliet findings). Under the current
# model the System-read set is EMPTY — getenv/getProperty are
# environment taint sources; ``_fold_tf_system_read`` is kept for any
# future authority-approved non-source read.
_TF_SYSTEM_READS = NON_SOURCE_SYSTEM_READS
_TF_FILE_FIELDS = NON_SOURCE_JVM_CONSTANT_FIELDS


class _FoldExt:
    """Bundled opt-in extensions threaded through the fold recursion:
    the taint-free tier and the cross-file resolver. ``None`` retains
    the pre-extension folder; indexed consumers also carry receiver scope."""

    __slots__ = (
        "allow_taint_free",
        "ban_tf_system_reads",
        "receiver_type",
        "shadowed_receiver_names",
        "receiver_is_value",
        "union_hits",
        "union_member_check",
        "xfile",
    )

    def __init__(self, allow_taint_free: bool = False, xfile=None,
                 receiver_type=None, ban_tf_system_reads: bool = False,
                 shadowed_receiver_names: frozenset[str] = frozenset(),
                 receiver_is_value=None) -> None:
        self.allow_taint_free = allow_taint_free
        self.xfile = xfile
        self.shadowed_receiver_names = frozenset(shadowed_receiver_names)
        self.receiver_is_value = receiver_is_value
        # receiver_type(name, node) -> exact locally-created class, or None.
        # Sound only when EVERY indexed definition of the local is a
        # creation of that same class (see JavaConstIndex).
        self.receiver_type = receiver_type
        # b42: count of non-agreeing definer merges resolved by the
        # taint-free union (audit attribution; empty when the tier is
        # off or every merge agreed).
        self.union_hits: list = []
        # b42: when the postpass locator classified any of THIS
        # finding's surviving source candidates as a system-read kind
        # (environment/properties/file/console/database/socket), a
        # system read cannot be taint-free FOR THIS FINDING — the read
        # is the suspected source, and calling it attacker-free is
        # exactly the circularity the all-candidates discipline
        # forbids.  Measured live: 17 Juliet ground-truth-bad
        # environment-source findings suppressed via the TF tier.
        self.ban_tf_system_reads: bool = ban_tf_system_reads
        # b42 x b40 composition: the union merges VALUE-CARRYING
        # members too, and a compile-time constant can violate a
        # value-based finding class on its own (the finite-value-set
        # path's per-element danger discipline — a set containing a
        # danger-bearing constant never suppresses).  The union holds
        # itself to the same bar: concrete string members pass through
        # this caller-supplied predicate (str list -> bool); None (no
        # danger authority at this entry) refuses any union containing
        # a concrete string member.
        self.union_member_check = None


def _tf_or_refuse(val: Any, ext) -> Any:
    if val is TAINT_FREE and (ext is None or not ext.allow_taint_free):
        return _REFUSE
    return val


def _parser():
    from core.analysis.cfg_builder_java import _get_parser
    return _get_parser()


def _method_scope_types() -> frozenset[str]:
    """Single-homed in the CFG builder (the scope oracle's owner) so
    the index and the builder can never disagree on what counts as a
    method-like scope."""
    from core.analysis.cfg_builder_java import METHOD_SCOPE_TYPES
    return METHOD_SCOPE_TYPES


def _collect_local_scopes(
    root: Node,
) -> list[tuple[int, int, Any]]:
    """Byte spans + positional local-scope oracles of every
    method-like scope under ``root``. Shares the CFG builder's scope
    oracle
    (:func:`core.analysis.cfg_builder_java._declared_local_scopes`)
    so the index and the builder can never disagree on what counts
    as a local."""
    from core.analysis.cfg_builder_java import _declared_local_scopes
    out: list[tuple[int, int, Any]] = []
    scope_types = _method_scope_types()
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type in scope_types:
            out.append(
                (n.start_byte, n.end_byte, _declared_local_scopes(n)),
            )
        stack.extend(c for c in n.children if c.is_named)
    return out


def _conversion_sensitive_names(root: Node) -> frozenset[str]:
    """File-wide refusal mask; same-name ambiguity never grants a type."""
    names: set[str] = set()
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type in ("variable_declarator", "formal_parameter",
                         "enhanced_for_statement", "resource"):
            name = node.child_by_field_name("name")
            declaration = node.parent if node.type == "variable_declarator" else node
            target = declaration.child_by_field_name("type") if declaration is not None else None
            if name is not None and target is not None \
                    and target.text in (b"char", b"float", b"double",
                                        b"Character", b"java.lang.Character"):
                names.add(cast(bytes, name.text).decode())
        pending.extend(node.named_children)
    return frozenset(names)


class JavaConstIndex:
    """Per-file index of simple definitions: (line, name) → RHS node.

    Only ``type name = expr;`` declarators and ``name = expr``
    assignments within ``line_span`` are indexed — anything else
    (array stores, field stores, compound assignments, ++/--) is
    absent, so lookups on it refuse.

    Scope discipline: a definition is indexed only when it sits
    inside a method-like scope (method / constructor / initializer)
    that declares the name as a local or parameter. A bare-name
    store whose name is NOT a declared local resolves to a FIELD of
    the enclosing class — the same ``name = expr`` syntax, but a
    binding any interleaved call can rewrite, which the reaching-
    defs oracle (call nodes define nothing) cannot see. Serving such
    a definition let ``all_definers_constant`` prove "constant sink
    argument" over a field a callee re-taints. Class-level field
    declarators are likewise skipped (and poison the receiver-type
    oracle for their name — a field's exact class is not stable
    across calls).
    """

    def __init__(self, source_text: str,
                 line_span: tuple[int, int],
                 java_file_path: str | None = None,
                 repo_root: str | None = None) -> None:
        self._defs: dict[tuple[int, str], Any] = {}
        # (lineno, name) keys that hold MORE THAN ONE write on the
        # line (one-liner if/else arms, chained statements).  A
        # line-keyed lookup cannot tell the reaching-defs oracle's
        # per-definition nodes apart, so serving any single RHS would
        # collapse distinct definers into one — measured as a live
        # false suppression when a one-liner if/else discriminant
        # folded to its first arm and pruned the tainted switch arm
        # (b42 trap fixture).  Such keys refuse.
        self._multi_write_lines: set[tuple[int, str]] = set()
        # (lineno, name) keys where a definer kind the index does NOT
        # record binds the name: enhanced-for headers, catch params,
        # try-with-resources names, pattern bindings, formal/lambda
        # parameters. The reaching-defs oracle emits these as definers
        # (correctly), but a line-keyed lookup cannot tell them apart
        # from a same-line indexed write — serving the indexed RHS for
        # BOTH mints a constant proof over the unindexed (possibly
        # tainted) binding. Such keys refuse, mirroring
        # _multi_write_lines for the indexed-vs-indexed collision.
        self._unindexed_definers: set[tuple[int, str]] = set()
        self._compound_writers: set[str] = set()
        # name -> exact created class, poisoned to None on any
        # non-creation or differently-typed definition.
        self._creation_types: dict[str, str | None] = {}
        # (start_byte, end_byte, positional local-scope oracle) per
        # method-like scope — the bare-name field-store gate.
        self._scopes: list[tuple[int, int, Any]] = []
        self.xfile = None
        if java_file_path:
            # repo_root may be absent: the resolver then serves only
            # the JDK tier (no tree lookups), which needs no root.
            try:
                from core.analysis.java_xfile_const import (
                    make_xfile_resolver,
                )
                self.xfile = make_xfile_resolver(java_file_path, repo_root)
            except Exception:  # noqa: BLE001 — optional layer
                self.xfile = None
        self.ok = False
        # A raw CST cannot prove Java token/value identity after Unicode
        # preprocessing. Reuse the CFG/XFile admission profile; do not guess
        # escape eligibility or rewrite source coordinates.
        from core.source.java_unicode import java_unicode_unverified

        if java_unicode_unverified(source_text, language="java"):
            return
        parser = _parser()
        if parser is None:
            return
        try:
            tree = parser.parse(source_text.encode("utf-8"))
        except Exception:  # noqa: BLE001
            return
        if tree.root_node.has_error:
            return  # Incomplete definitions cannot establish a constant value.
        self._scopes = _collect_local_scopes(tree.root_node)
        conversion_sensitive = _conversion_sensitive_names(tree.root_node)
        lo, hi = line_span
        stack = [tree.root_node]
        while stack:
            n = stack.pop()
            if n.start_point[0] + 1 > hi or n.end_point[0] + 1 < lo:
                continue
            if n.type == "variable_declarator":
                name = n.child_by_field_name("name")
                value = n.child_by_field_name("value")
                if (name is not None and name.type == "identifier"
                        and value is not None):
                    nm = name.text.decode()
                    if not self._is_scoped_local(n, nm):
                        # Class-level field declarator (or a
                        # declarator inside a scope shape the
                        # collector doesn't model): never a local
                        # definition — skip, and poison the
                        # receiver-type oracle for the name.
                        self._creation_types[nm] = None
                        continue
                    key = (n.start_point[0] + 1, nm)
                    if key in self._defs:
                        self._multi_write_lines.add(key)
                    self._defs[key] = value
                    self._note_creation(nm, value)
            elif n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                right = n.child_by_field_name("right")
                op = n.child_by_field_name("operator")
                if left is not None and left.type == "identifier":
                    lname = left.text.decode()
                    if op is not None and op.type != "=":
                        # +=, -=, ... — a writer this index doesn't
                        # model; every lookup of the name must refuse.
                        self._compound_writers.add(lname)
                    elif right is not None:
                        if not self._is_scoped_local(n, lname):
                            # Bare-name FIELD store (no declared
                            # local of that name in the enclosing
                            # method): same syntax as a local
                            # rebinding, but any interleaved call
                            # can rewrite the field — never index
                            # (absence refuses the lookup), and
                            # poison the receiver-type oracle.
                            self._creation_types[lname] = None
                            continue
                        akey = (n.start_point[0] + 1, lname)
                        if akey in self._defs:
                            self._multi_write_lines.add(akey)
                        self._defs[akey] = right
                        self._note_creation(lname, right)
            elif n.type == "update_expression":
                # Parentheses preserve the updated scalar variable. Missing
                # this writer can let its same-line initializer serve the
                # update node's reaching definition as well.
                operands = n.named_children
                operand = _paren_unwrap(operands[0]) if len(operands) == 1 else None
                if operand is not None and operand.type == "identifier":
                    operand_text = operand.text
                    if operand_text is None:
                        raise AttributeError("'NoneType' object has no attribute 'decode'",
                                             name="decode", obj=None)
                    self._compound_writers.add(operand_text.decode())
            elif n.type in ("enhanced_for_statement", "resource",
                            "instanceof_expression", "formal_parameter",
                            "spread_parameter"):
                nm = n.child_by_field_name("name")
                if nm is None and n.type == "spread_parameter":
                    variable = next((c for c in n.named_children
                                     if c.type == "variable_declarator"), None)
                    nm = variable.child_by_field_name("name") if variable is not None else None
                if nm is not None and nm.type == "identifier":
                    self._note_unindexed_definer(n, nm)
            elif n.type == "catch_formal_parameter":
                idents = [c for c in n.children
                          if c.type == "identifier"]
                if idents:
                    self._note_unindexed_definer(n, idents[-1])
            elif n.type in ("type_pattern", "record_pattern_component"):
                for c in n.children:
                    if c.type == "identifier":
                        self._note_unindexed_definer(n, c)
            elif n.type == "lambda_expression":
                params = n.child_by_field_name("parameters")
                if params is not None and params.type == "identifier":
                    self._note_unindexed_definer(n, params)
            stack.extend(n.children)
        # Later writes do not retain a declared target type. Known char /
        # floating names therefore cannot borrow their RHS's value kind.
        # File-wide name ambiguity only removes evidence; it grants none.
        for key, rhs in tuple(self._defs.items()):
            if key[1] in conversion_sensitive and rhs.parent is not None \
                    and rhs.parent.type == "assignment_expression":
                del self._defs[key]
        self.ok = True

    def _note_unindexed_definer(self, construct: Node, name_node: Node) -> None:
        """Record every line the binding construct or its name node
        starts on — reaching-defs definer nodes may carry either."""
        nm = name_node.text.decode()  # type: ignore[union-attr]
        self._unindexed_definers.add((construct.start_point[0] + 1, nm))
        self._unindexed_definers.add((name_node.start_point[0] + 1, nm))
        # An unknown binding cannot borrow a same-named creation in another scope.
        self._creation_types[nm] = None

    def _is_scoped_local(self, node: Node, name: str) -> bool:
        """True when ``node`` sits inside a method-like scope where a
        preceding in-scope declarator vouches for ``name`` AT THE
        NODE's position. The INNERMOST containing scope decides — a
        local class's methods are their own scopes, never windows
        into the enclosing method. Positional vouching means a dead
        block-scoped declarator elsewhere in the method (after the
        store, in a disjoint block) serves nothing."""
        innermost: tuple[int, int, Any] | None = None
        for s, e, scopes in self._scopes:
            if s <= node.start_byte and node.end_byte <= e:
                if innermost is None or (e - s) < \
                        (innermost[1] - innermost[0]):
                    innermost = (s, e, scopes)
        return innermost is not None and \
            innermost[2].vouches(name, node.start_byte)

    def _is_value_receiver(self, node: Node, name: str) -> bool:
        # Reads can capture an outer local; stores still use the innermost oracle.
        for start, end, scopes in self._scopes:
            if start <= node.start_byte and node.end_byte <= end \
                    and scopes.vouches(name, node.start_byte):
                return True
        return name in _member_value_names_at(node)

    def receiver_type_at(self, name: str, node: Node) -> str | None:
        # A member/capture must not borrow a same-named local's creation proof.
        if not self._is_scoped_local(node, name):
            return None
        return self.receiver_type(name)

    def _note_creation(self, name: str, value: Node) -> None:
        """Track exact-creation-typed locals: usable as a method-call
        receiver class only when EVERY definition creates the same
        class. Any other definition shape poisons the name."""
        cls = _exact_creation_class(value)
        if name in self._creation_types:
            if self._creation_types[name] != cls:
                self._creation_types[name] = None
        else:
            self._creation_types[name] = cls

    def receiver_type(self, name: str) -> str | None:
        if name in self._compound_writers:
            return None
        return self._creation_types.get(name)

    def rhs_at(self, lineno: int, name: str):
        if name in self._compound_writers:
            return None
        if (lineno, name) in self._multi_write_lines:
            # Two+ writes to the name on one line: a line-keyed lookup
            # cannot disambiguate the oracle's definition nodes, and
            # serving either RHS collapses distinct definers (the b42
            # one-liner if/else trap).  Refuse.
            return None
        if (lineno, name) in self._unindexed_definers:
            # A definer kind the index never records binds the name on
            # this line (enhanced-for header, catch/formal param,
            # resource, pattern binding): the oracle's definer for it
            # would be served THIS indexed RHS — a constant proof over
            # the unindexed binding.  Refuse (same one-liner
            # co-location class as _multi_write_lines).
            return None
        return self._defs.get((lineno, name))


def fold_expr(node, resolve_name, array_resolver=None,
          config_resolver=None, conduit_resolver=None,
          allow_taint_free: bool = False, xfile_resolver=None,
          shadowed_receiver_names: frozenset[str] = frozenset()) -> Any:
    """Fold a tree-sitter Java expression node to a constant.

    ``resolve_name(name, depth)`` returns the name's constant value or
    ``_REFUSE``. ``array_resolver(node, resolve_name, depth)`` — when
    supplied (see :mod:`core.analysis.value_set_java`) — resolves an
    ``array_access`` read; without it every array access refuses.
    ``allow_taint_free`` opts into the :data:`TAINT_FREE` tier (the
    result may then be TAINT_FREE instead of a value); off (default),
    taint-free subexpressions refuse and behavior is unchanged.
    ``xfile_resolver`` (see :mod:`core.analysis.java_xfile_const`)
    resolves cross-file static-final fields and returns-literal
    methods. ``shadowed_receiver_names`` names source-proven value bindings
    that cannot act as class/package receiver heads in this expression.
    Returns the folded value, TAINT_FREE (opt-in), or
    ``_REFUSE``.
    """
    ext = None
    if allow_taint_free or xfile_resolver is not None or shadowed_receiver_names:
        ext = _FoldExt(allow_taint_free=allow_taint_free,
                       xfile=xfile_resolver,
                       shadowed_receiver_names=shadowed_receiver_names)
    val = _fold(node, resolve_name, 0, array_resolver, config_resolver,
                conduit_resolver, ext)
    return _tf_or_refuse(val, ext)


REFUSE = _REFUSE


def _receiver_chain(node: Node) -> str | None:
    """Dotted text of an identifier/field_access chain (``Utils`` /
    ``org.owasp.benchmark.helpers.Utils``); None for anything else."""
    if node is None:
        return None
    if node.type == "identifier":
        return node.text.decode("utf-8", "replace")  # type: ignore[union-attr]
    if node.type == "field_access":
        obj = _receiver_chain(node.child_by_field_name("object"))  # type: ignore[arg-type]
        fld = node.child_by_field_name("field")
        if obj is not None and fld is not None \
                and fld.type == "identifier":
            return obj + "." + fld.text.decode("utf-8", "replace")  # type: ignore[union-attr]
    if node.type == "scoped_identifier":
        return node.text.decode("utf-8", "replace")  # type: ignore[union-attr]
    return None


def _tf_string_members_clear(ext, members) -> bool:
    """b40 discipline for TAINT_FREE mints that have SEEN concrete
    string members (concat algebra, pure-call concat, the
    unknown-selector ternary): each member must clear the caller's
    danger predicate, exactly like :func:`_tf_union` — a value-based
    finding class is violated by the constant itself, however
    attacker-free the selection around it. No predicate at this entry
    means no danger authority: refuse, never assume. Non-string
    members (TAINT_FREE sentinels, ints, bools) carry no charset and
    pass through."""
    strs = [m for m in members if isinstance(m, str)]
    if not strs:
        return True
    if ext is None:
        return False
    chk = ext.union_member_check
    return chk is not None and bool(chk(strs))


def _member_value_names_at(node: Node) -> frozenset[str]:
    """Ancestor-owned field/record names, excluding sibling/nested bodies."""
    from core.analysis.cfg_node_tables import JAVA_TABLES

    names: set[str] = set()
    current = node.parent
    while current is not None:
        for member in current.named_children:
            if current.type == "enum_body" and member.type == "enum_constant":
                # Direct constants are implicit value fields of this enum,
                # not type names or members borrowed from a sibling body.
                ident = member.child_by_field_name("name")
                if ident is not None and ident.type == "identifier":
                    names.add(cast(bytes, ident.text).decode())
                continue
            if member.type not in ("field_declaration", "constant_declaration"):
                continue
            for declaration in member.named_children:
                if declaration.type == "variable_declarator":
                    ident = declaration.child_by_field_name("name")
                    if ident is not None:
                        names.add(cast(bytes, ident.text).decode())
        body = current.child_by_field_name("body")
        parameters = current.child_by_field_name("parameters")
        if body is not None and body.type in JAVA_TABLES.scope_barriers \
                and parameters is not None:
            # A record header's parameters also declare implicit fields.
            for parameter in parameters.named_children:
                ident = parameter.child_by_field_name("name")
                if ident is not None:
                    names.add(cast(bytes, ident.text).decode())
        current = current.parent
    return frozenset(names)


def _exact_creation_class(node: Node) -> str | None:
    """Named construction without an enclosing instance or anonymous body."""
    if node.type != "object_creation_expression" or any(
            child.type in ("class_body", ".") for child in node.children):
        return None
    ty = node.child_by_field_name("type")
    if ty is None:
        return None
    cls = cast(bytes, ty.text).decode("utf-8", "replace").split("<", 1)[0]
    return None if _type_receiver_is_shadowed(ty, cls) else cls


def _type_receiver_is_shadowed(node, chain: str) -> bool:
    from core.analysis.cfg_builder_java import _type_shadow_names_at

    return chain.split(".", 1)[0] in _type_shadow_names_at(node)


def _type_import_at(node: Node, name: str) -> str | None:
    from core.analysis.cfg_builder_java import build_import_map

    root = node
    while root.parent is not None:
        root = root.parent
    imports, _statics = build_import_map(root)
    return imports.get(name)


def _is_jvm_string_name(node: Node, ext) -> bool:
    from core.analysis.cfg_builder_java import _type_shadow_names_at

    if "String" in _type_shadow_names_at(node, include_top_level=True):
        return False
    imported = _type_import_at(node, "String")
    if imported is not None:
        return imported == "java.lang.String"
    if ext is not None and ext.xfile is not None \
            and ext.xfile.source_class_may_exist("String"):
        return False
    return True


def _receiver_is_shadowed(node, ext) -> bool:
    chain = _receiver_chain(node)
    if chain is None:
        return False
    if _type_receiver_is_shadowed(node, chain):
        return True
    if ext is None:
        return False
    head = chain.split(".", 1)[0]
    return (head in ext.shadowed_receiver_names
            or (ext.receiver_is_value is not None and ext.receiver_is_value(node, head)))


def _fold_direct_int_array_length(node, resolve_name, depth, array_resolver,
                                  config_resolver, conduit_resolver, ext):
    """One indexed fresh int-initializer cardinality, never an array value."""
    if ext is None or ext.receiver_is_value is None or depth + 3 > _MAX_DEPTH:
        return _REFUSE
    array = node.child_by_field_name("object")
    field = node.child_by_field_name("field")
    if (array is None or array.type != "array_creation_expression"
            or field is None or field.type != "identifier" or field.text != b"length"):
        return _REFUSE
    # Bound the original source/tree before inspecting any initializer list.
    if (node.has_error or node.has_changes or array.has_error or array.has_changes
            or not _string_valueof_pattern_clear(node)):
        return _REFUSE
    parts = [child for child in array.named_children
             if child.type not in {"line_comment", "block_comment"}]
    if (len(parts) != 3 or parts[0].type != "integral_type"
            or parts[0].text != b"int" or parts[1].type != "dimensions"
            or parts[1].text != b"[]" or parts[2].type != "array_initializer"):
        return _REFUSE
    elements = [child for child in parts[2].named_children
                if child.type not in {"line_comment", "block_comment"}]
    if len(elements) > 256:
        return _REFUSE
    # The existing Arrays models' closed signed-int syntax and width proof.
    # Validate every eager element even though only cardinality escapes.
    for element in elements:
        literal = element
        if element.type == "unary_expression":
            operator = element.child_by_field_name("operator")
            literal = element.child_by_field_name("operand")
            if operator is None or operator.text != b"-" or depth + 4 > _MAX_DEPTH:
                return _REFUSE
        if (literal is None or literal.has_error or literal.has_changes
                or literal.type != "decimal_integer_literal"):
            return _REFUSE
        raw = literal.text
        if (not isinstance(raw, bytes) or not 1 <= len(raw) <= 10
                or any(byte not in b"0123456789" for byte in raw)
                or (len(raw) > 1 and raw[0] == 48)
                or not _shift_left_is_int(element)):
            return _REFUSE
        value = _fold(element, resolve_name, depth + 3, array_resolver,
                      config_resolver, conduit_resolver, ext)
        if type(value) is not int or not _INT_MIN <= value <= _INT_MAX:
            return _REFUSE
    return len(elements)


def _fold_field_access(node: Node, ext) -> Any:
    """``File.separator``-class taint-free fields and cross-file
    static-final resolution. Only fires under an extension context —
    the default folder refuses every field access, unchanged."""
    if ext is None:
        return _REFUSE
    obj = node.child_by_field_name("object")
    fld = node.child_by_field_name("field")
    if obj is None or fld is None or fld.type != "identifier":
        return _REFUSE
    field = fld.text.decode("utf-8", "replace")  # type: ignore[union-attr]
    if field == "length" and obj.type == "method_invocation":
        # Terminal encoded-byte cardinality only; never export a byte array.
        if node.has_error or node.has_changes or obj.has_error or obj.has_changes:
            return _REFUSE
        method = obj.child_by_field_name("name")
        literal = obj.child_by_field_name("object")
        arguments = obj.child_by_field_name("arguments")
        if (method is None or method.text != b"getBytes"
                or literal is None or literal.type != "string_literal"
                or literal.has_error or literal.has_changes
                or not 2 <= literal.end_byte - literal.start_byte <= 16386
                or arguments is None or arguments.has_error
                or arguments.has_changes or arguments.child_count > 32):
            return _REFUSE
        inputs = [child for child in arguments.named_children
                  if child.type not in {"line_comment", "block_comment"}]
        if len(inputs) != 1 or inputs[0].type != "field_access":
            return _REFUSE
        charset = inputs[0]
        charset_owner = charset.child_by_field_name("object")
        charset_field = charset.child_by_field_name("field")
        if (charset.has_error or charset.has_changes
                or charset_owner is None or charset_field is None
                or charset_field.type != "identifier" or charset_field.text != b"UTF_8"
                or not _indexed_static_receiver_clear(
                    node, charset_owner, charset_field, ext, "StandardCharsets")):
            return _REFUSE
        # Preserve the closed guard's unedited native compilation-unit view.
        root = node
        for _ in range(64):
            if root.parent is None:
                break
            root = root.parent
        else:
            return _REFUSE
        if root.type != "program" or root.has_error or root.has_changes:
            return _REFUSE
        text = _fold_basic_escaped_literal(literal, '"')
        if type(text) is not str or len(text) > 4096:
            return _REFUSE
        size = 0
        for char in text:
            code = ord(char)
            if code > 255:
                return _REFUSE  # Latin-1 scalar subset; no surrogate/Unicode model.
            size += 1 if code <= 127 else 2
            if size > 4096:
                return _REFUSE
        return size
    chain = _receiver_chain(obj)
    if chain is None or _receiver_is_shadowed(obj, ext):
        return _REFUSE
    # Native int32 compile-time Integer fields only under the same closed
    # indexed target proof as Integer calls. The checked syntax is the actual
    # field identifier, never a fabricated argument list or callback type fact.
    if chain == "Integer" and field in {"MIN_VALUE", "MAX_VALUE", "SIZE", "BYTES"}:
        # Preserve every successful original cross-file field result first,
        # including same/default-package classes and existing TF policy.
        if ext.xfile is not None:
            legacy = ext.xfile.resolve_field(chain, field, ext.allow_taint_free)
            if legacy is not _REFUSE:
                return legacy
        if not _indexed_static_receiver_clear(node, obj, fld, ext, "Integer"):
            return _REFUSE
        return {"MIN_VALUE": -(1 << 31), "MAX_VALUE": (1 << 31) - 1,
                "SIZE": 32, "BYTES": 4}[field]
    if ext.allow_taint_free and chain in ("File", "java.io.File") \
            and field in _TF_FILE_FIELDS:
        if chain == "java.io.File":
            return TAINT_FREE
        # Use this expression's compilation unit, including when folding
        # a cross-file initializer whose imports differ from the caller's.
        from core.analysis.cfg_builder_java import _type_shadow_names_at

        imported = _type_import_at(obj, "File")
        if imported == "java.io.File":
            return TAINT_FREE
        declared = "File" in _type_shadow_names_at(obj, include_top_level=True)
        source_may_exist = (ext.xfile is not None
                            and ext.xfile.source_class_may_exist("File"))
        if imported is not None or declared or source_may_exist:
            if ext.xfile is not None:
                return ext.xfile.resolve_field(imported or chain, field, True)
            return _REFUSE
        # Preserve the unresolved/wildcard shortcut only after available
        # source lookup has established a miss, rather than a refusal.
        return TAINT_FREE
    if ext.xfile is not None:
        return ext.xfile.resolve_field(chain, field,
                                       ext.allow_taint_free)
    return _REFUSE


def _fold_tf_system_read(node: Node, resolve_name, depth, array_resolver,
                         config_resolver, conduit_resolver, ext) -> Any:
    """``System.<read>("lit")`` → TAINT_FREE for authority-approved
    NON-SOURCE reads only. Under the current threat model that set is
    EMPTY (getenv/getProperty are environment taint sources — the b44
    counterexample class; see core.analysis.threat_model_java), so
    this producer refuses everything today; it stays wired for any
    future read the authority approves. Literal (or folded-constant)
    name required; the two-arg default must itself fold or be
    taint-free."""
    if ext is None or not ext.allow_taint_free:
        return _REFUSE
    if ext.ban_tf_system_reads:
        # b42's per-finding circularity ban. With the authority's
        # non-source set empty this branch is structurally
        # never-firing (the name gate below refuses first) — kept as
        # defense-in-depth with its tests as never-firing pins.
        return _REFUSE
    name_node = node.child_by_field_name("name")
    obj = node.child_by_field_name("object")
    if name_node is None or obj is None:
        return _REFUSE
    if name_node.text.decode() not in _TF_SYSTEM_READS:  # type: ignore[union-attr]
        return _REFUSE
    chain = _receiver_chain(obj)
    if (chain is None or _receiver_is_shadowed(obj, ext)
            or chain.rsplit(".", 1)[-1] != "System"):
        return _REFUSE
    args_node = node.child_by_field_name("arguments")
    args = [c for c in (args_node.children if args_node else ())
            if c.is_named]
    if not args or len(args) > 2:
        return _REFUSE
    key = _fold(args[0], resolve_name, depth + 1, array_resolver,
                config_resolver, conduit_resolver, ext)
    if not isinstance(key, str):
        return _REFUSE
    if len(args) == 2:
        dflt = _fold(args[1], resolve_name, depth + 1, array_resolver,
                     config_resolver, conduit_resolver, ext)
        if dflt is _REFUSE or dflt is None:
            return _REFUSE
    if name_node.text.decode() == "getProperty":  # type: ignore[union-attr]
        # System properties are runtime-writable (System.setProperty
        # from ANY code — including copying request data into one), so
        # a property read is taint-free only under the cross-file
        # resolver's tree-wide proof that this key is never written
        # and no variable-key write exists. No resolver, no proof —
        # refuse. getenv has no self-write API and needs no scan.
        if ext.xfile is None or not ext.xfile.tf_property_key_ok(key):
            return _REFUSE
    return TAINT_FREE


def _identity_string_cast_type(node: Node) -> bool:
    """Closed String/java.lang.String syntax, preserving ordinary trivia.

    This is no import/type binder. Reject extra prefixes, type arguments,
    annotations and unknown syntax rather than compare a dotted suffix.
    """
    pending = [node]
    names = []
    visited = 0
    while pending:
        current = pending.pop()
        visited += 1
        if visited > 8 or current.has_error or current.is_missing:
            return False
        if current.type == "type_identifier":
            if current.end_byte - current.start_byte not in (4, 6):
                return False
            name = current.text
            if name not in {b"String", b"java", b"lang"}:
                return False
            names.append(name)
            continue
        if current.type != "scoped_type_identifier" or current.child_count > 32:
            return False
        raw_type_children = [current.child(i) for i in range(current.child_count)]
        children = [child for child in raw_type_children
                    if child is not None and child.type not in {"line_comment", "block_comment"}]
        if (len(children) != 3 or children[1].type != "."
                or children[0].type not in {"type_identifier", "scoped_type_identifier"}
                or children[2].type != "type_identifier"):
            return False
        pending.extend((children[2], children[0]))
    return names in ([b"String"], [b"java", b"lang", b"String"])


def _fold(node: Node, resolve_name, depth: int, array_resolver=None,
          config_resolver=None, conduit_resolver=None, ext=None) -> Any:
    if node is None or depth > _MAX_DEPTH:
        return _REFUSE
    t = node.type
    if t == "parenthesized_expression":
        inner = [c for c in node.children if c.is_named]
        return _fold(inner[0], resolve_name, depth + 1, array_resolver,
                 config_resolver, conduit_resolver, ext) \
            if len(inner) == 1 else _REFUSE
    if t == "field_access":
        cardinality = _fold_direct_int_array_length(
            node, resolve_name, depth, array_resolver,
            config_resolver, conduit_resolver, ext)
        if cardinality is not _REFUSE:
            return cardinality
        return _fold_field_access(node, ext)
    if t == "object_creation_expression":
        return _fold_ascii_byte_string_constructor(node, ext)
    if t == "cast_expression":
        # Only the identity cast folds: ``(String) e`` where ``e``
        # folds to a str is the same str (the OWASP-style collection
        # round-trip's ubiquitous shape). Numeric casts can truncate
        # or reinterpret, so every non-String target refuses — the
        # wrong-value direction here selects wrong branches downstream.
        ty = node.child_by_field_name("type")
        val = node.child_by_field_name("value")
        if node.has_error or ty is None or val is None:
            return _REFUSE
        if (not _identity_string_cast_type(ty)
                or any(child not in (ty, val)
                       and child.type not in {"line_comment", "block_comment"}
                       for child in node.named_children)):
            return _REFUSE
        v = _fold(val, resolve_name, depth + 1, array_resolver,
                  config_resolver, conduit_resolver, ext)
        if v is TAINT_FREE:
            return v
        return v if isinstance(v, str) and not isinstance(v, _JavaChar) else _REFUSE
    if t == "array_access" and array_resolver is not None:
        return array_resolver(node, resolve_name, depth + 1)
    if t == "decimal_integer_literal":
        try:
            v = int(node.text.decode())  # type: ignore[union-attr]
        except ValueError:
            return _REFUSE
        return v if _INT_MIN <= v <= _INT_MAX else _REFUSE
    if t in ("hex_integer_literal", "octal_integer_literal", "binary_integer_literal"):
        # Non-decimal int literals denote a signed 32-bit bit pattern.
        # Keep a closed lexical subset and cap source work; long suffixes,
        # invalid underscore positions and wider values remain unresolved.
        raw_bytes = node.text
        if node.has_error or not isinstance(raw_bytes, bytes) or len(raw_bytes) > 128:
            return _REFUSE
        try:
            raw = raw_bytes.decode("ascii")
        except UnicodeDecodeError:
            return _REFUSE
        if t == "hex_integer_literal":
            if not raw.startswith(("0x", "0X")):
                return _REFUSE
            base, allowed, digits = 16, "0123456789abcdefABCDEF", raw[2:]
        elif t == "binary_integer_literal":
            if not raw.startswith(("0b", "0B")):
                return _REFUSE
            base, allowed, digits = 2, "01", raw[2:]
        else:
            if not raw.startswith("0") or len(raw) < 2:
                return _REFUSE
            base, allowed, digits = 8, "01234567", raw
        if (not digits or digits[0] not in allowed or digits[-1] not in allowed
                or any(c not in allowed + "_" for c in digits)):
            return _REFUSE
        value = int(digits.replace("_", ""), base)
        if value > 0xFFFFFFFF:
            return _REFUSE
        return value if value <= _INT_MAX else value - 0x100000000
    if t == "string_literal":
        # DECODED value, not raw text: the raw quote-inclusive form
        # made "a" + "b" fold to a value that compared unequal to the
        # folded "ab" — a wrong False in exactly the branch-selection
        # position where it could pick the wrong ternary/switch arm.
        # Escapes use a closed, single-pass Java subset.
        raw = node.text.decode()  # type: ignore[union-attr]
        if "\\" in raw:
            return _fold_basic_escaped_literal(node, '"')
        if len(raw) < 2:
            return _REFUSE
        if raw.startswith('"""'):
            # General text-block indentation/escape semantics stay unknown.
            return _fold_zero_margin_text_block(node)
        return raw[1:-1]
    if t in ("true", "false"):
        return t == "true"
    if t == "null_literal":
        return None
    if t == "character_literal":
        # Preserve char identity through name/field resolution; addition
        # of two characters must not use String concatenation. Escaped
        # chars use the same closed subset and retain _JavaChar provenance.
        raw = node.text.decode()  # type: ignore[union-attr]
        if "\\" in raw:
            return _fold_basic_escaped_literal(node, "'")
        if len(raw) != 3:
            return _REFUSE
        return _JavaChar(raw[1:-1])
    if t == "method_invocation":
        # The taint-free System-read producer runs BEFORE the config
        # resolver: System.getProperty/getenv is never a
        # Properties-file read, and b22's hook claims every
        # getProperty spelling with a refusal that must not shadow
        # the (opt-in) taint-freedom conclusion. With the tier off
        # this is a no-op and the config resolver's ordering is
        # unchanged.
        tf = _fold_tf_system_read(node, resolve_name, depth,
                                  array_resolver, config_resolver,
                                  conduit_resolver, ext)
        if tf is TAINT_FREE:
            return tf
        if config_resolver is not None:
            cfg = config_resolver(node, depth + 1)
            if cfg is not None:
                # a getProperty read: the resolver owns the verdict —
                # a refusal must not fall through to the pure-call
                # allowlist (it would refuse anyway, but the refusal
                # accounting belongs to the config resolver).
                return cfg
        if conduit_resolver is not None:
            def _refold(child, d):
                return _fold(child, resolve_name, d, array_resolver,
                             config_resolver, conduit_resolver, ext)
            cv = conduit_resolver(node, _refold, depth + 1)
            if cv is not None:
                # a resolvable conduit call: the resolver owns the
                # verdict (value or REFUSE); never fall through to the
                # pure-call allowlist. Conduits refuse null constants
                # at derivation, so None stays an unambiguous
                # "not a conduit call" sentinel.
                return cv
        if ext is not None and ext.xfile is not None:
            xf = _fold_xfile_call(node, ext)
            if xf is not _REFUSE:
                return xf
        return _fold_pure_call(node, resolve_name, depth, array_resolver,
                               config_resolver, conduit_resolver, ext)
    if t == "identifier":
        return resolve_name(node.text.decode(), depth + 1)  # type: ignore[union-attr]
    if t == "unary_expression":
        operand = node.child_by_field_name("operand")
        op = node.child_by_field_name("operator")
        # Java admits this decimal magnitude only as the immediate
        # operand of unary minus. It cannot fold as a positive int first.
        if (op is not None and op.type == "-" and operand is not None
                and operand.type == "decimal_integer_literal"
                and not node.has_error and operand.text == b"2147483648"):
            return _INT_MIN
        val = _fold(operand, resolve_name, depth + 1, array_resolver, config_resolver, conduit_resolver, ext)  # type: ignore[arg-type]
        if val is _REFUSE or val is TAINT_FREE or op is None:
            return _REFUSE
        text = op.type
        if text == "+" and _is_int(val):
            return val if _INT_MIN <= val <= _INT_MAX else _REFUSE
        if text == "~" and not node.has_error and _is_int(val):
            return ~val if _INT_MIN <= val <= _INT_MAX else _REFUSE
        if text == "-" and isinstance(val, int) and not isinstance(val, bool):
            v = -val
            return v if _INT_MIN <= v <= _INT_MAX else _REFUSE
        if text == "!" and isinstance(val, bool):
            return not val
        return _REFUSE
    if t == "binary_expression":
        left_node = node.child_by_field_name("left")
        right_node = node.child_by_field_name("right")
        left = _fold(left_node, resolve_name, depth + 1, array_resolver, config_resolver, conduit_resolver, ext)  # type: ignore[arg-type]
        if left is _REFUSE:
            return _REFUSE
        op_node = node.child_by_field_name("operator")
        op = op_node.type if op_node is not None else ""  # type: ignore[assignment]
        # Short-circuit forms fold on the left operand alone when it
        # decides the result — mirrors Java evaluation order.
        if op == "&&" and left is False:
            return False
        if op == "||" and left is True:
            return True
        right = _fold(node.child_by_field_name("right"), resolve_name, depth + 1, array_resolver, config_resolver, conduit_resolver, ext)  # type: ignore[arg-type]
        if right is _REFUSE:
            return _REFUSE
        if (op == "/" and type(left) is int and left == _INT_MIN
                and type(right) is int and right == -1):
            # Java's sole signed-int division overflow yields MIN_VALUE.
            # Scalar callbacks erase int/long width; require source proof
            # on both operands and leave the untyped binop unchanged.
            if (node.has_error or not _shift_left_is_int(left_node)
                    or not _shift_left_is_int(right_node)):
                return _REFUSE
            return _INT_MIN
        if op in ("&", "|", "^") and (type(left) is bool or type(right) is bool):
            # Java's eager Boolean overload needs BOTH concrete operands.
            # Keep mixed numeric/Boolean values and errored source unresolved.
            if node.has_error or type(left) is not bool or type(right) is not bool:
                return _REFUSE
            return ((left and right) if op == "&" else
                    (left or right) if op == "|" else left != right)
        if op in ("<<", ">>", ">>>"):
            # Values alone erase int-vs-long width. Only a source-proven
            # int left operand permits Java's five-bit distance mask.
            if (node.has_error or not _shift_left_is_int(left_node)
                    or type(left) is not int or type(right) is not int
                    or not (_INT_MIN <= left <= _INT_MAX
                            and _INT_MIN <= right <= _INT_MAX)):
                return _REFUSE
            distance = right & 31
            if op == ">>":
                return left >> distance
            shifted = (left << distance if op == "<<"
                       else (left & 0xFFFFFFFF) >> distance)
            bits = shifted & 0xFFFFFFFF
            return bits if bits <= _INT_MAX else bits - 0x100000000
        if left is TAINT_FREE or right is TAINT_FREE:
            # Taint-free algebra: string concatenation of
            # constant/taint-free operands is taint-free (an attacker
            # controls neither side); every other operator refuses —
            # comparisons on an unknown value have no truth value.
            # A concrete string operand is a MEMBER of the result and
            # must clear the danger predicate (b40 composition).
            if op == "+" and all(
                    v is TAINT_FREE or isinstance(v, str)
                    for v in (left, right)):
                if not _tf_string_members_clear(ext, (left, right)):
                    return _REFUSE
                return TAINT_FREE
            return _REFUSE
        if op in ("==", "!=") and not _eq_semantics_are_value(
                left_node, right_node, left, right):
            return _REFUSE
        if op == "+":
            mixed_string = ((type(left) is str and type(right) in (int, bool))
                            or (type(right) is str and type(left) in (int, bool)))
            if mixed_string:
                # Preserve Java's String conversion of bounded primitives,
                # never Object formatting or a char/long width guess.
                text = left if type(left) is str else right
                value = right if type(left) is str else left
                value_node = right_node if type(left) is str else left_node
                if node.has_error or len(text) > 4096:
                    return _REFUSE
                if type(value) is int:
                    if (not _INT_MIN <= value <= _INT_MAX
                            or not _shift_left_is_int(value_node)):
                        return _REFUSE
                    rendered = str(value)
                else:
                    rendered = "true" if value else "false"
                if sum(2 if ord(char) > 0xFFFF else 1 for char in text) + len(rendered) > 4096:
                    return _REFUSE
                joined = text + rendered if type(left) is str else rendered + text
                return _string_from_utf16_units(_utf16_units(joined))
            # Two char literals undergo numeric promotion, not String
            # concatenation. Their Python str representation loses that
            # distinction; numeric char arithmetic is not modelled here.
            operands = (_paren_unwrap(left_node), _paren_unwrap(right_node))
            if all(n is not None and n.type == "character_literal" for n in operands):
                return _REFUSE
        return _fold_binop(op, left, right)  # type: ignore[arg-type]
    if t == "ternary_expression":
        cond = _fold(node.child_by_field_name("condition"), resolve_name, depth + 1, array_resolver, config_resolver, conduit_resolver, ext)  # type: ignore[arg-type]
        if not isinstance(cond, bool):
            if ext is not None and ext.allow_taint_free:
                # Unknown selection over two attacker-free branches is
                # attacker-free — taint-freedom, never a usable value.
                # Each concrete string branch is a member of the
                # result and must clear the danger predicate (b40).
                cons = _fold(node.child_by_field_name("consequence"), resolve_name, depth + 1, array_resolver, config_resolver, conduit_resolver, ext)  # type: ignore[arg-type]
                alt = _fold(node.child_by_field_name("alternative"), resolve_name, depth + 1, array_resolver, config_resolver, conduit_resolver, ext)  # type: ignore[arg-type]
                if cons is not _REFUSE and alt is not _REFUSE:
                    if not _tf_string_members_clear(ext, (cons, alt)):
                        return _REFUSE
                    return TAINT_FREE
            return _REFUSE
        branch = "consequence" if cond else "alternative"
        value = _fold(node.child_by_field_name(branch), resolve_name, depth + 1, array_resolver, config_resolver, conduit_resolver, ext)  # type: ignore[arg-type]
        if _is_int(value) or isinstance(value, _JavaChar):
            # Numeric conditional types depend on BOTH arms, even when
            # the condition is constant. Refuse unmodelled promotion or
            # narrowing rather than expose the selected RHS unchanged.
            other = "alternative" if cond else "consequence"
            other_value = _fold(node.child_by_field_name(other), resolve_name, depth + 1, array_resolver, config_resolver, conduit_resolver, ext)  # type: ignore[arg-type]
            if type(other_value) is not type(value):
                return _REFUSE
        return value
    return _REFUSE


def _fold_xfile_call(node: Node, ext) -> Any:
    """Cross-file returns-literal method calls: ``Cls.m(...)`` (static),
    ``new Cls(...).m(...)`` (exact runtime class by construction), and
    ``recv.m(...)`` where the extension context proves recv's every
    definition creates the SAME class. Creation arguments are
    irrelevant: the resolved body is a single ``return`` of an
    expression that cannot reference parameters or instance state."""
    obj = node.child_by_field_name("object")
    name_node = node.child_by_field_name("name")
    if obj is None or name_node is None:
        return _REFUSE
    args_node = node.child_by_field_name("arguments")
    if args_node is None or args_node.has_error:
        return _REFUSE
    # Comments are named grammar nodes, but do not supply arguments.
    argc = len([c for c in args_node.named_children
                if c.type not in {"line_comment", "block_comment"}])
    method = name_node.text.decode("utf-8", "replace")  # type: ignore[union-attr]
    cls: str | None = None
    if obj.type == "object_creation_expression":
        cls = _exact_creation_class(obj)
    elif obj.type == "identifier":
        recv = obj.text.decode("utf-8", "replace")  # type: ignore[union-attr]
        typed = ext.receiver_type(recv, obj) if ext.receiver_type else None
        if _receiver_is_shadowed(obj, ext) and typed is None:
            return _REFUSE
        cls = typed or recv
    else:
        if _receiver_is_shadowed(obj, ext):
            return _REFUSE
        cls = _receiver_chain(obj)
    if not cls:
        return _REFUSE
    binding_protocol = getattr(ext.xfile, "requires_indexed_receiver", None)
    if not callable(binding_protocol):
        return _REFUSE
    requirement = binding_protocol(cls)
    if type(requirement) is not bool or (requirement and ext.receiver_is_value is None):
        return _REFUSE
    return ext.xfile.resolve_method(cls, method, argc,
                                    ext.allow_taint_free)


# String value models computed on folded-constant receivers. Models are
# total on their checked domains and locale-independent as restricted below.
# Intern models content only, never pool effects or reference identity.
# Finite allowlist of twenty-four modelled method names.
_PURE_STRING_METHODS = frozenset({
    "charAt", "length", "substring", "toLowerCase", "toUpperCase",
    "trim", "concat", "isEmpty", "isBlank", "equalsIgnoreCase", "equals", "hashCode", "startsWith", "endsWith", "compareTo", "indexOf", "lastIndexOf", "replace", "replaceAll", "replaceFirst", "matches", "repeat", "codePointAt", "codePointBefore", "codePointCount", "offsetByCodePoints", "toString", "intern", "translateEscapes", "stripIndent",
})


def _string_valueof_pattern_clear(node: Node) -> bool:
    """Negative-only pattern uncertainty veto, not a binding/flow proof."""
    root = node
    for _ in range(64):
        if root.parent is None:
            break
        root = root.parent
    else:
        return False
    if root.has_error or root.end_byte - root.start_byte > 65536:
        return False
    raw = root.text
    if not isinstance(raw, bytes) or b"\\u" in raw:
        return False  # Java preprocessing can hide a pattern's value name.
    pending = [root]
    visited = 0
    separate_bodies = {
        "method_declaration", "constructor_declaration", "compact_constructor_declaration",
        "lambda_expression", "class_body", "interface_body", "enum_body",
        "annotation_type_body", "field_declaration", "constant_declaration",
        "static_initializer", "block",
    }
    while pending:
        current = pending.pop()
        visited += 1
        if visited > 4096:
            return False
        contains_call = (current.start_byte <= node.start_byte
                         and node.end_byte <= current.end_byte)
        if current.type in separate_bodies and not contains_call:
            continue  # These lexical bodies cannot export pattern variables.
        if current.type in {"switch_expression", "switch_statement"}:
            return False  # No switch-pattern flow binding is established here.
        names = []
        if current.type == "instanceof_expression":
            name = current.child_by_field_name("name")
            if name is not None:
                names.append(name)
        elif current.type in {"type_pattern", "record_pattern_component"}:
            names = [child for child in current.children if child.type == "identifier"]
            if not names:
                return False
        elif "pattern" in current.type:
            return False
        for name in names:
            text = name.text
            if (name.type != "identifier" or not isinstance(text, bytes)
                    or text == b"String" or any(not 32 <= byte <= 126 for byte in text)):
                return False
        children = current.children
        if len(children) > 4096 - visited - len(pending):
            return False
        pending.extend(children)
    return True


def _indexed_static_receiver_clear(node, obj, args_node, ext, type_name):
    """Existing closed indexed static-target proof for explicitly admitted JDK types.

    This is not a general Java binder: no index/explicit import/plain owner,
    or any value/static-import/pattern/source uncertainty, means refusal.
    """
    targets = {"Boolean": "java.lang.Boolean", "Math": "java.lang.Math",
               "Locale": "java.util.Locale", "Integer": "java.lang.Integer",
               "Objects": "java.util.Objects", "String": "java.lang.String",
               "Double": "java.lang.Double", "Character": "java.lang.Character",
               "URLEncoder": "java.net.URLEncoder", "Base64": "java.util.Base64",
               "HexFormat": "java.util.HexFormat",
               "Pattern": "java.util.regex.Pattern", "Matcher": "java.util.regex.Matcher", "UUID": "java.util.UUID", "URI": "java.net.URI",
               "StandardCharsets": "java.nio.charset.StandardCharsets",
               "Duration": "java.time.Duration", "Arrays": "java.util.Arrays",
               "LocalDate": "java.time.LocalDate",
               "ByteBuffer": "java.nio.ByteBuffer", "Collections": "java.util.Collections"}
    if type_name not in targets:
        return False
    if (node.has_error or args_node is None or args_node.has_error
            or obj.type != "identifier" or obj.text != type_name.encode("ascii")
            or ext is None or ext.receiver_is_value is None
            or _receiver_is_shadowed(obj, ext)):
        return False
    from core.analysis.cfg_builder_java import _type_shadow_names_at

    if (type_name in _type_shadow_names_at(obj, include_top_level=True)
            or _type_import_at(obj, type_name) != targets[type_name]):
        return False
    # Static value imports are a separate namespace from type imports.
    # The local/member oracle cannot exclude those bindings. Inspect only
    # bounded, authentic import declarations; wildcard value sets refuse.
    root = obj
    for _ in range(64):
        if root.parent is None:
            break
        root = root.parent
    else:
        return False
    if len(root.children) > 256:
        return False
    # Java preprocessing and identifier-ignorable characters can hide a
    # value binding from this raw-source index. This new capability is
    # deliberately limited to bounded printable ASCII source plus layout.
    if root.end_byte - root.start_byte > 65536:
        return False
    raw_source = root.text
    if (not isinstance(raw_source, bytes) or b"\\u" in raw_source
            or any(byte not in (9, 10, 13) and not 32 <= byte <= 126
                   for byte in raw_source)):
        return False
    # No inherited/outer/anonymous value namespace is proven by the
    # local index. Admit only a direct ordinary method of a plain
    # top-level class with implicit Object inheritance.
    scope = obj
    for _ in range(64):
        if scope is None or scope.type in {
                "lambda_expression", "class_body", "class_declaration",
                "interface_declaration", "enum_declaration", "record_declaration"}:
            return False
        if scope.type == "method_declaration":
            break
        scope = scope.parent
    else:
        return False
    body = scope.parent
    owner = body.parent if body is not None else None
    if (body is None or body.type != "class_body" or owner is None
            or owner.type != "class_declaration" or owner.parent != root
            or any(child.type not in {"identifier", "type_identifier", "class_body", "modifiers"}
                   for child in owner.named_children)
            or any(child.type == "type_parameters" for child in scope.named_children)):
        return False
    # The positional oracle does not prove flow-sensitive pattern scope
    # after a terminating guard. Refuse such method contexts as a whole;
    # do not invent a flow binder or treat a missed binding as absence.
    pending = [scope]
    visited = 0
    while pending:
        current = pending.pop()
        visited += 1
        if (visited > 2048 or "pattern" in current.type
                or current.type in {"instanceof", "instanceof_expression",
                                    "switch", "switch_expression", "switch_statement"}):
            return False
        children = current.children
        if len(children) > 2048 - visited - len(pending):
            return False
        pending.extend(children)
    for declaration in root.children:
        if declaration.type != "import_declaration":
            continue
        children = declaration.children
        if len(children) > 64:
            return False
        if not any(child.type == "static" for child in children):
            continue
        if any(child.type == "asterisk" for child in children):
            return False
        scoped = [child for child in children
                  if child.type == "scoped_identifier"]
        if len(scoped) != 1:
            return False
        imported_name = scoped[0].child_by_field_name("name")
        if imported_name is None or imported_name.text == type_name.encode("ascii"):
            return False
    return True


def _closed_double_order_key(node, ext):
    """Private source order key; never produce a floating-point scalar."""
    if node is None or node.has_error:
        return None
    if node.type == "field_access":
        receiver = node.child_by_field_name("object")
        field = node.child_by_field_name("field")
        if (receiver is None or field is None or field.type != "identifier"
                or not _indexed_static_receiver_clear(node, receiver, field, ext, "Double")):
            return None
        return {b"NEGATIVE_INFINITY": (0, 0, 0),
                b"POSITIVE_INFINITY": (2, 0, 0),
                b"NaN": (3, 0, 0)}.get(field.text)
    negative = False
    if node.type == "unary_expression":
        operator = node.child_by_field_name("operator")
        if operator is None or operator.type not in {"+", "-"}:
            return None
        negative = operator.type == "-"
        node = node.child_by_field_name("operand")
    if node is None or node.has_error or node.type != "decimal_floating_point_literal":
        return None
    raw = node.text
    if (not isinstance(raw, bytes) or not 3 <= len(raw) <= 8
            or not raw.endswith(b".0")):
        return None
    digits = raw[:-2]
    if (any(byte not in b"0123456789" for byte in digits)
            or (len(digits) > 1 and digits[0] == 48)):
        return None
    # <=999999 integral values are exact in binary64, without float parsing.
    magnitude = int(digits)
    value = -magnitude if negative else magnitude
    # Java total order distinguishes the two zeros; numerical comparison does not.
    return (1, value, 0 if negative and magnitude == 0 else 1)


def _closed_double_category(node, ext):
    """Classify a tiny source-backed double domain without producing floats."""
    if node is None or node.has_error:
        return None
    if node.type == "field_access":
        receiver = node.child_by_field_name("object")
        field = node.child_by_field_name("field")
        if (receiver is None or field is None or field.type != "identifier"
                or not _indexed_static_receiver_clear(node, receiver, field, ext, "Double")):
            return None
        if field.text == b"NaN":
            return "nan"
        if field.text in {b"POSITIVE_INFINITY", b"NEGATIVE_INFINITY"}:
            return "infinite"
        return None
    if node.type == "unary_expression":
        operator = node.child_by_field_name("operator")
        if operator is None or operator.type not in {"+", "-"}:
            return None
        node = node.child_by_field_name("operand")
    if node is None or node.has_error or node.type != "decimal_floating_point_literal":
        return None
    # Plain decimal source only, bounded away from overflow and nonzero
    # underflow: at most six digits on each side, no exponent/suffix/separator.
    raw = node.text
    if not isinstance(raw, bytes) or len(raw) > 13:
        return None
    parts = raw.split(b".")
    if (len(parts) != 2 or not all(1 <= len(part) <= 6 for part in parts)
            or any(byte < 48 or byte > 57 for part in parts for byte in part)):
        return None
    return "finite"


def _boolean_literal_syntax(node):
    """Only a bounded native boolean literal, optionally parenthesized."""
    for _ in range(_MAX_DEPTH + 1):
        if node is None or node.has_error:
            return False
        if node.type in {"true", "false"}:
            return node.text in {b"true", b"false"}
        if node.type != "parenthesized_expression" or node.child_count > 8:
            return False
        children = [child for child in node.children if child.is_named]
        if len(children) != 1:
            return False
        node = children[0]
    return False


def _decimal_long_to_int(node):
    """Closed source long literal narrowing only; never expose a long value."""
    if node is None or node.has_error:
        return _REFUSE
    negative = False
    if node.type == "unary_expression":
        operator = node.child_by_field_name("operator")
        if operator is None or operator.type not in {"+", "-"}:
            return _REFUSE
        negative = operator.type == "-"
        node = node.child_by_field_name("operand")
    if node is None or node.has_error or node.type != "decimal_integer_literal":
        return _REFUSE
    raw = node.text
    if (not isinstance(raw, bytes) or not 2 <= len(raw) <= 32
            or raw[-1:] not in {b"L", b"l"}):
        return _REFUSE
    digits = raw[:-1]
    if (any(byte < 48 or byte > 57 for byte in digits)
            or (len(digits) > 1 and digits[0] == 48)):
        return _REFUSE
    # Bound before conversion. Any admitted magnitude is a valid decimal
    # signed-long literal as well as an int candidate; larger values throw
    # or are unsupported, so no Long.MIN_VALUE lexical exception is needed.
    if len(digits) > 10:
        return _REFUSE
    magnitude = int(digits)
    value = -magnitude if negative else magnitude
    return value if _INT_MIN <= value <= _INT_MAX else _REFUSE


def _indexed_constructor_type_clear(node, ext, type_name="BigDecimal"):
    """Separate closed indexed constructor-type proof for the literal adapter.

    This is not a general Java binder: no index/explicit import/plain owner,
    or any value/static-import/pattern/source uncertainty, means refusal.
    """
    targets = {"BigDecimal": "java.math.BigDecimal", "String": "java.lang.String",
               "BigInteger": "java.math.BigInteger",
               "StringBuilder": "java.lang.StringBuilder"}
    if node is None or node.type != "object_creation_expression" or node.has_error:
        return False
    obj = node.child_by_field_name("type")
    args_node = node.child_by_field_name("arguments")
    # Only the actual unqualified type and argument-list nodes are admitted.
    # No enclosing object, anonymous class, annotations or type arguments.
    named = [child for child in node.named_children
             if child.type not in {"line_comment", "block_comment"}]
    if (obj is None or args_node is None or len(named) != 2
            or any(child.type not in {"type_identifier", "argument_list"} for child in named)):
        return False
    if type_name not in targets:
        return False
    if (node.has_error or args_node is None or args_node.has_error
            or obj.type != "type_identifier" or obj.text != type_name.encode("ascii")
            or ext is None or ext.receiver_is_value is None
            or type_name in ext.shadowed_receiver_names
            or ext.receiver_is_value(obj, type_name)):
        return False
    from core.analysis.cfg_builder_java import _type_shadow_names_at

    if (type_name in _type_shadow_names_at(obj, include_top_level=True)
            or _type_import_at(obj, type_name) != targets[type_name]):
        return False
    # Static value imports are a separate namespace from type imports.
    # The local/member oracle cannot exclude those bindings. Inspect only
    # bounded, authentic import declarations; wildcard value sets refuse.
    root = obj
    for _ in range(64):
        if root.parent is None:
            break
        root = root.parent
    else:
        return False
    if len(root.children) > 256:
        return False
    # Java preprocessing and identifier-ignorable characters can hide a
    # value binding from this raw-source index. This new capability is
    # deliberately limited to bounded printable ASCII source plus layout.
    if root.end_byte - root.start_byte > 65536:
        return False
    raw_source = root.text
    if (not isinstance(raw_source, bytes) or b"\\u" in raw_source
            or any(byte not in (9, 10, 13) and not 32 <= byte <= 126
                   for byte in raw_source)):
        return False
    # No inherited/outer/anonymous value namespace is proven by the
    # local index. Admit only a direct ordinary method of a plain
    # top-level class with implicit Object inheritance.
    scope = obj
    for _ in range(64):
        if scope is None or scope.type in {
                "lambda_expression", "class_body", "class_declaration",
                "interface_declaration", "enum_declaration", "record_declaration"}:
            return False
        if scope.type == "method_declaration":
            break
        scope = scope.parent
    else:
        return False
    body = scope.parent
    owner = body.parent if body is not None else None
    if (body is None or body.type != "class_body" or owner is None
            or owner.type != "class_declaration" or owner.parent != root
            or any(child.type not in {"identifier", "type_identifier", "class_body", "modifiers"}
                   for child in owner.named_children)
            or any(child.type == "type_parameters" for child in scope.named_children)):
        return False
    # The positional oracle does not prove flow-sensitive pattern scope
    # after a terminating guard. Refuse such method contexts as a whole;
    # do not invent a flow binder or treat a missed binding as absence.
    pending = [scope]
    visited = 0
    while pending:
        current = pending.pop()
        visited += 1
        if (visited > 2048 or "pattern" in current.type
                or current.type in {"instanceof", "instanceof_expression",
                                    "switch", "switch_expression", "switch_statement"}):
            return False
        children = current.children
        if len(children) > 2048 - visited - len(pending):
            return False
        pending.extend(children)
    for declaration in root.children:
        if declaration.type != "import_declaration":
            continue
        children = declaration.children
        if len(children) > 64:
            return False
        if not any(child.type == "static" for child in children):
            continue
        if any(child.type == "asterisk" for child in children):
            return False
        scoped = [child for child in children
                  if child.type == "scoped_identifier"]
        if len(scoped) != 1:
            return False
        imported_name = scoped[0].child_by_field_name("name")
        if imported_name is None or imported_name.text == type_name.encode("ascii"):
            return False
    return True


def _fold_ascii_byte_string_constructor(node, ext):
    """Direct ASCII byte initializer to String content, never a byte[] value.

    Source/type proof precedes payload inspection. Fresh constructor reference
    identity remains governed by the unchanged equality refusal boundary.
    """
    if not _indexed_constructor_type_clear(node, ext, "String"):
        return _REFUSE
    arguments = node.child_by_field_name("arguments")
    args = [child for child in arguments.named_children
            if child.type not in {"line_comment", "block_comment"}]
    if len(args) != 2:
        return _REFUSE
    array, charset = args
    if (charset.type != "string_literal" or charset.has_error
            or charset.text != b'"US-ASCII"'
            or array.type != "array_creation_expression" or array.has_error):
        return _REFUSE
    parts = [child for child in array.named_children
             if child.type not in {"line_comment", "block_comment"}]
    if (len(parts) != 3 or parts[0].type != "integral_type"
            or parts[0].text != b"byte" or parts[1].type != "dimensions"
            or parts[1].text != b"[]" or parts[2].type != "array_initializer"):
        return _REFUSE
    elements = [child for child in parts[2].named_children
                if child.type not in {"line_comment", "block_comment"}]
    if len(elements) > 256:
        return _REFUSE
    values = []
    for element in elements:
        raw = element.text
        if (element.type != "decimal_integer_literal" or element.has_error
                or not isinstance(raw, bytes) or not 1 <= len(raw) <= 3
                or any(byte < 48 or byte > 57 for byte in raw)):
            return _REFUSE
        value = int(raw)
        if value > 127 or raw != str(value).encode("ascii"):
            return _REFUSE
        values.append(chr(value))
    return "".join(values)


def _ascii_decimal_literal_parts(node, resolve_name, depth, array_resolver,
                                 config_resolver, conduit_resolver, ext):
    """Return bounded signed unscaled integer/scale, never a Decimal value."""
    if node is None or node.type != "string_literal" or node.has_error:
        return None
    text = _fold(node, resolve_name, depth + 1, array_resolver,
                 config_resolver, conduit_resolver, ext)
    if type(text) is not str or not text or len(text) > 32 or not text.isascii():
        return None
    negative = text[0] == "-"
    if text[0] in {"+", "-"}:
        text = text[1:]
    pieces = text.split(".")
    if (not 1 <= len(pieces) <= 2 or not all(1 <= len(piece) <= 9 for piece in pieces)
            or any(not "0" <= char <= "9" for piece in pieces for char in piece)):
        return None
    # At most18digits and9scale; alignment below stays <=27decimaldigits.
    magnitude = int("".join(pieces))
    scale = len(pieces[1]) if len(pieces) == 2 else 0
    return (-magnitude if negative else magnitude), scale


def _ascii_string_template(template, arguments) -> Any:
    """Only literal ASCII plus %s and %% on known native String contents."""
    if (type(template) is not str or len(template) > 4096 or not template.isascii()
            or len(arguments) > 32 or any(type(value) is not str
                or len(value) > 4096 or not value.isascii() for value in arguments)):
        return _REFUSE
    pieces: list[str] = []
    size = index = used = 0
    while index < len(template):
        piece = template[index]
        index += 1
        if piece == "%":
            if index == len(template):
                return _REFUSE
            conversion = template[index]
            index += 1
            if conversion == "%":
                piece = "%"
            elif conversion == "s" and used < len(arguments):
                piece = arguments[used]
                used += 1
            else:
                return _REFUSE
        size += len(piece)
        if size > 4096:
            return _REFUSE
        pieces.append(piece)
    return "".join(pieces) if used == len(arguments) else _REFUSE


def _fold_fresh_stringbuilder_terminal(node, depth, ext):
    """Closed immutable terminal projection; never expose a builder value."""
    def arguments(call):
        if (call is None or call.has_error or call.has_changes or call.is_missing
                or call.child_count > 32):
            return None
        args = call.child_by_field_name("arguments")
        if (args is None or args.has_error or args.has_changes or args.is_missing
                or args.child_count > 32):
            return None
        return [child for child in args.named_children
                if child.type not in {"line_comment", "block_comment"}]

    def literal(value, physical_depth):
        if (physical_depth > _MAX_DEPTH or value.type != "string_literal"
                or value.has_error or value.has_changes or value.is_missing
                or not 2 <= value.end_byte - value.start_byte <= 4098):
            return _REFUSE
        raw = value.text
        if (not isinstance(raw, bytes) or raw[:1] != b'"' or raw[-1:] != b'"'
                or b"\\" in raw or b'"' in raw[1:-1]
                or any(byte < 32 or byte > 126 for byte in raw[1:-1])):
            return _REFUSE
        return raw[1:-1].decode("ascii")

    if arguments(node) != []:
        return _REFUSE
    current = node.child_by_field_name("object")
    physical_depth = depth + 1
    suffixes = []
    while current is not None and current.type == "method_invocation":
        if physical_depth > _MAX_DEPTH or len(suffixes) == 2:
            return _REFUSE
        name = current.child_by_field_name("name")
        args = arguments(current)
        if name is None or name.text != b"append" or args is None or len(args) != 1:
            return _REFUSE
        value = literal(args[0], physical_depth + 1)
        if value is _REFUSE:
            return _REFUSE
        suffixes.append(value)
        current = current.child_by_field_name("object")
        physical_depth += 1
    # Charge the base's literal slot even for the empty constructor. Walking
    # a chain in RAM must not bypass the existing physical recursion budget.
    if (current is None or physical_depth + 1 > _MAX_DEPTH
            or not _indexed_constructor_type_clear(current, ext, "StringBuilder")):
        return _REFUSE
    args = arguments(current)
    if args is None or len(args) > 1:
        return _REFUSE
    seed = literal(args[0], physical_depth + 1) if args else ""
    if seed is _REFUSE or len(seed) + sum(map(len, suffixes)) > 4096:
        return _REFUSE
    return seed + "".join(reversed(suffixes))


def _fold_pure_call(node: Node, resolve_name, depth: int,
                    array_resolver=None,
          config_resolver=None, conduit_resolver=None, ext=None) -> Any:
    """Fold the pure-function allowlist on a receiver that itself
    folds: ``charAt``/``length`` (the original pair), plus
    ``substring``/``toLowerCase``/``toUpperCase``/``trim``/``concat``/``isEmpty``/``equals``/``hashCode``/``startsWith``/``endsWith``/``compareTo``/``indexOf``/``lastIndexOf``/``equalsIgnoreCase``/``replace``/``repeat``/``codePointAt``/``codePointBefore``/``codePointCount``/``offsetByCodePoints``/``toString``/``intern``
    (zero-arg case variants only — the Locale-taking overloads refuse)
    and static ``String.valueOf`` on an already-folded value. A
    TAINT_FREE receiver stays TAINT_FREE through the value-erasing
    string ops except ``isEmpty``/``equals``/``hashCode``/``startsWith``/``endsWith``/``compareTo``/``indexOf``/``lastIndexOf``/``equalsIgnoreCase``/``replace``/``repeat``/``codePointAt``/``codePointBefore``/``codePointCount``/``offsetByCodePoints``/``toString``/``intern``, which require concrete Strings; every
    argument must still fold to a constant. ``toString`` and ``intern``
    require a concrete String and preserve content only; no pool effects or
    reference comparisons are inferred. ``startsWith``, ``indexOf`` and
    ``lastIndexOf`` also admit an explicit signed-int UTF-16 offset on bounded
    concrete Strings. A separate bounded int-code-point search subset requires
    complete source admission and canonical signed-int arguments; it preserves
    UTF-16 index units without inferring character/long overload typing.
    Like ``charAt``/``substring``, index values rely on valid Java call typing
    and the original resolver's canonical-int contract, not scalar type proof.
    Indexed consumers may additionally fold ``Boolean.parseBoolean`` on a
    bounded known ASCII String under an explicit ``java.lang.Boolean`` import,
    only when the closed owner/source/import/pattern/value-binding guards below
    establish that capability. Raw folding without authentic index binding
    facts refuses this call. The same indexed target proof additionally admits
    explicit-import ``Math.min``/``Math.max`` with two source-proven literal int
    expressions whose folded values are canonical signed-int32; ``Math.abs``
    admits one such expression, including Java's MIN_VALUE overflow rule.
    ``Math.floorDiv``/``Math.floorMod`` admit two such expressions with a
    nonzero divisor, retaining signed-floor semantics and int overflow. No scalar-only
    overload typing is inferred. Closed indexed Double category predicates
    additionally classify direct standard nonfinite fields or short plain decimal
    double literals, returning bool only; standalone floating values still refuse.
    Every other call refuses as before."""
    name_node = node.child_by_field_name("name")
    obj = node.child_by_field_name("object")
    if name_node is None or obj is None:
        return _REFUSE
    method = name_node.text.decode()  # type: ignore[union-attr]
    args_node = node.child_by_field_name("arguments")
    args = [c for c in (args_node.children if args_node else ())
            if c.is_named]
    # Callback presence skips this new projection, never the old fallback:
    # an inner append may have an existing caller-owned String verdict.
    if (method == "toString" and array_resolver is None
            and config_resolver is None and conduit_resolver is None
            and ext is not None and ext.xfile is None):
        projected = _fold_fresh_stringbuilder_terminal(node, depth, ext)
        if projected is not _REFUSE:
            return projected
    # Folding consumers use unedited source-backed trees, whose text is bytes.
    # Textless/edited trees are already unsupported at the name read above;
    # this identity cast adds no fallback or change to that input contract.
    if method == "regionMatches":
        # Closed case-sensitive relation between two independently offset
        # literal windows. No arbitrary value/type or ignoreCase inference.
        if (node.has_error or node.has_changes or args_node is None
                or args_node.has_error or args_node.has_changes
                or args_node.child_count > 32):
            return _REFUSE
        inputs = [arg for arg in args
                  if arg.type not in {"line_comment", "block_comment"}]
        if len(inputs) != 4:
            return _REFUSE
        literals = (obj, inputs[1])
        region_values: list[str] = []
        for region_literal in literals:
            if (region_literal.type != "string_literal" or region_literal.has_error
                    or region_literal.has_changes
                    or not 2 <= region_literal.end_byte - region_literal.start_byte <= 16386):
                return _REFUSE
            value = _fold_basic_escaped_literal(region_literal, '"')
            if (type(value) is not str or len(value) > 4096
                    or any(ord(char) > 127 for char in value)):
                return _REFUSE
            region_values.append(value)
        coordinates = []
        for argument in (inputs[0], inputs[2], inputs[3]):
            if (argument.type != "decimal_integer_literal"
                    or argument.has_error or argument.has_changes):
                return _REFUSE
            raw = argument.text
            if (not isinstance(raw, bytes) or not 1 <= len(raw) <= 4
                    or any(not 48 <= byte <= 57 for byte in raw)
                    or (len(raw) > 1 and raw[0] == 48)):
                return _REFUSE
            coordinate = int(raw)
            if coordinate > 4096:
                return _REFUSE
            coordinates.append(coordinate)
        left, right = region_values
        left_start, right_start, length = coordinates
        if (left_start > len(left) or right_start > len(right)
                or length > len(left) - left_start
                or length > len(right) - right_start):
            return False
        return (left[left_start:left_start + length]
                == right[right_start:right_start + length])
    if method in {"size", "isEmpty"} and obj.type == "method_invocation":
        factory_name = obj.child_by_field_name("name")
        factory_owner = obj.child_by_field_name("object")
        factory_args = obj.child_by_field_name("arguments")
        # A failed standard-factory proof falls through: a source-defined
        # nCopies returning String may already feed the old isEmpty model.
        if (factory_name is not None and factory_name.text == b"nCopies"
                and factory_owner is not None
                and _indexed_static_receiver_clear(
                    obj, factory_owner, factory_args, ext, "Collections")
                and factory_args is not None):
            if (node.has_error or args_node is None or args_node.has_error
                    or any(arg.type not in {"line_comment", "block_comment"}
                           for arg in args)):
                return _REFUSE
            inputs = [arg for arg in factory_args.named_children
                      if arg.type not in {"line_comment", "block_comment"}]
            if len(inputs) != 2 or inputs[0].type != "decimal_integer_literal":
                return _REFUSE
            raw_count = inputs[0].text
            if (not isinstance(raw_count, bytes) or not 1 <= len(raw_count) <= 2
                    or any(not 48 <= byte <= 57 for byte in raw_count)
                    or (len(raw_count) > 1 and raw_count[0] == 48)):
                return _REFUSE
            count = int(raw_count)
            if count > 64:
                return _REFUSE
            # Even zero copies evaluates its second argument. Accept only
            # direct pure String/null source literals, never an unknown call.
            element = inputs[1]
            if element.type == "string_literal":
                value = _fold(element, resolve_name, depth + 1, array_resolver,
                              config_resolver, conduit_resolver, ext)
                if (type(value) is not str or len(value) > 4096
                        or len(_utf16_units(value)) > 4096):
                    return _REFUSE
            elif element.type != "null_literal":
                return _REFUSE
            # Export only cardinality, without constructing a List/value/null.
            return count if method == "size" else count == 0
    if method == "getInt" and obj.type == "method_invocation":
        factory_name = obj.child_by_field_name("name")
        factory_owner = obj.child_by_field_name("object")
        factory_args = obj.child_by_field_name("arguments")
        if (factory_name is not None and factory_name.text == b"wrap"
                and factory_owner is not None and factory_args is not None
                and _indexed_static_receiver_clear(
                    obj, factory_owner, factory_args, ext, "ByteBuffer")):
            if (node.has_error or args_node is None or args_node.has_error
                    or any(arg.type not in {"line_comment", "block_comment"}
                           for arg in args)):
                return _REFUSE
            inputs = [arg for arg in factory_args.named_children
                      if arg.type not in {"line_comment", "block_comment"}]
            if (len(inputs) != 1 or inputs[0].has_error
                    or inputs[0].type != "array_creation_expression"):
                return _REFUSE
            parts = [child for child in inputs[0].named_children
                     if child.type not in {"line_comment", "block_comment"}]
            if (len(parts) != 3 or parts[0].type != "integral_type"
                    or parts[0].text != b"byte" or parts[1].type != "dimensions"
                    or parts[1].text != b"[]" or parts[2].type != "array_initializer"):
                return _REFUSE
            elements = [child for child in parts[2].named_children
                        if child.type not in {"line_comment", "block_comment"}]
            if len(elements) != 4:
                return _REFUSE
            bits = 0
            for element in elements:
                negative = False
                literal: Node | None = element
                if element.type == "unary_expression":
                    operator = element.child_by_field_name("operator")
                    literal = element.child_by_field_name("operand")
                    if operator is None or operator.type != "-":
                        return _REFUSE
                    negative = True
                if (literal is None or literal.has_error
                        or literal.type != "decimal_integer_literal"):
                    return _REFUSE
                raw = literal.text
                if (not isinstance(raw, bytes) or not 1 <= len(raw) <= 3
                        or any(byte not in b"0123456789" for byte in raw)
                        or (len(raw) > 1 and raw[0] == 48)):
                    return _REFUSE
                magnitude = int(raw)
                if (magnitude > (128 if negative else 127)
                        or (negative and magnitude == 0)):
                    return _REFUSE
                value = -magnitude if negative else magnitude
                bits = (bits << 8) | (value & 255)
            # Fresh wrap starts at zero in BIG_ENDIAN order, no buffer escapes.
            return bits if bits <= _INT_MAX else bits - 0x100000000
    if (method == "compare"
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "Double")):
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 2:
            return _REFUSE
        left_key = _closed_double_order_key(actual_args[0], ext)
        right_key = _closed_double_order_key(actual_args[1], ext)
        if left_key is None or right_key is None:
            return _REFUSE
        return (left_key > right_key) - (left_key < right_key)
    if method in {"isLeapYear", "getDayOfYear"} and obj.type == "method_invocation":
        factory_name = obj.child_by_field_name("name")
        factory_owner = obj.child_by_field_name("object")
        factory_args = obj.child_by_field_name("arguments")
        if (factory_name is not None and factory_name.text == b"of"
                and factory_owner is not None and factory_args is not None
                and _indexed_static_receiver_clear(
                    obj, factory_owner, factory_args, ext, "LocalDate")):
            if (node.has_error or args_node is None or args_node.has_error
                    or any(arg.type not in {"line_comment", "block_comment"}
                           for arg in args)):
                return _REFUSE
            inputs = [arg for arg in factory_args.named_children
                      if arg.type not in {"line_comment", "block_comment"}]
            if len(inputs) != 3:
                return _REFUSE
            date_values: list[int] = []
            for position, argument in enumerate(inputs):
                if argument.has_error or argument.type != "decimal_integer_literal":
                    return _REFUSE
                raw = argument.text
                maximum_digits = 4 if position == 0 else 2
                if (not isinstance(raw, bytes) or not 1 <= len(raw) <= maximum_digits
                        or any(byte not in b"0123456789" for byte in raw)
                        or (len(raw) > 1 and raw[0] == 48)):
                    return _REFUSE
                date_values.append(int(raw))
            year, month, day = date_values
            if not 1 <= year <= 9999 or not 1 <= month <= 12:
                return _REFUSE
            leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
            days = (31, 29 if leap else 28, 31, 30, 31, 30,
                    31, 31, 30, 31, 30, 31)
            if not 1 <= day <= days[month - 1]:
                return _REFUSE
            # Validate the factory even for a query that only uses the year.
            if method == "isLeapYear":
                return leap
            return sum(days[:month - 1]) + day
    if (method == "equals"
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "Objects")):
        inputs = [arg for arg in args
                  if arg.type not in {"line_comment", "block_comment"}]
        if len(inputs) != 2:
            return _REFUSE
        object_equality_values: list[str | None] = []
        for argument in inputs:
            if argument.type == "null_literal":
                object_equality_values.append(None)  # Local proof bit; no global folded null.
                continue
            if (argument.type != "string_literal" or argument.has_error
                    or argument.has_changes
                    or not 2 <= argument.end_byte - argument.start_byte <= 16386):
                return _REFUSE
            value = _fold_basic_escaped_literal(argument, '"')
            if (type(value) is not str or len(value) > 4096
                    or any(ord(char) > 127 for char in value)):
                return _REFUSE
            object_equality_values.append(value)
        # Both eagerly evaluated arguments are closed before null shortcuts.
        # This is nullable String content equality, never reference identity.
        return object_equality_values[0] == object_equality_values[1]
    if (method in {"indexOfSubList", "lastIndexOfSubList"}
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "Collections")):
        inputs = [arg for arg in args
                  if arg.type not in {"line_comment", "block_comment"}]
        factories_clear = len(inputs) == 2
        for factory in (inputs if factories_clear else ()):
            factory_name = factory.child_by_field_name("name")
            factory_owner = factory.child_by_field_name("object")
            factory_args = factory.child_by_field_name("arguments")
            if (factory.type != "method_invocation" or factory_name is None
                    or factory_name.text != b"asList" or factory_owner is None
                    or not _indexed_static_receiver_clear(
                        factory, factory_owner, factory_args, ext, "Arrays")):
                factories_clear = False
                break
        if factories_clear:
            lists = []
            for factory in inputs:
                factory_arguments = factory.child_by_field_name("arguments")
                if factory_arguments is None:
                    return _REFUSE
                elements = [arg for arg in factory_arguments.named_children
                            if arg.type not in {"line_comment", "block_comment"}]
                if len(elements) > 8:
                    return _REFUSE
                sublist_values: list[str] = []
                for literal in elements:
                    if (literal.type != "string_literal" or literal.has_error
                            or literal.has_changes
                            or not 2 <= literal.end_byte - literal.start_byte <= 4098):
                        return _REFUSE
                    value = _fold_basic_escaped_literal(literal, '"')
                    if (type(value) is not str or len(value) > 1024
                            or any(ord(char) > 127 for char in value)):
                        return _REFUSE
                    sublist_values.append(value)
                lists.append(sublist_values)
            # Both complete inputs are known before empty-target results.
            # At most nine starts and eight String comparisons per start.
            source, sublist_target = lists
            result = -1
            for start in range(len(source) - len(sublist_target) + 1):
                if all(source[start + offset] == value
                       for offset, value in enumerate(sublist_target)):
                    result = start
                    if method == "indexOfSubList":
                        break
            return result
        # Failed standard-target proofs retain legacy dispatch fallthrough.
    if (method in {"min", "max"}
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "Collections")):
        inputs = [arg for arg in args
                  if arg.type not in {"line_comment", "block_comment"}]
        if len(inputs) == 1:
            factory = inputs[0]
            factory_name = factory.child_by_field_name("name")
            factory_owner = factory.child_by_field_name("object")
            factory_args = factory.child_by_field_name("arguments")
            if (factory.type == "method_invocation" and factory_name is not None
                    and factory_name.text == b"asList" and factory_owner is not None
                    and _indexed_static_receiver_clear(
                        factory, factory_owner, factory_args, ext, "Arrays")
                    and factory_args is not None):
                elements = [arg for arg in factory_args.named_children
                            if arg.type not in {"line_comment", "block_comment"}]
                if not 1 <= len(elements) <= 8:
                    return _REFUSE  # Empty natural-order selection throws.
                collection_extrema_values: list[str] = []
                for literal in elements:
                    if (literal.type != "string_literal" or literal.has_error
                            or literal.has_changes
                            or not 2 <= literal.end_byte - literal.start_byte <= 4098):
                        return _REFUSE
                    value = _fold_basic_escaped_literal(literal, '"')
                    if (type(value) is not str or len(value) > 1024
                            or any(ord(char) > 127 for char in value)):
                        return _REFUSE
                    collection_extrema_values.append(value)
                # In the closed ASCII domain lexicographic order is Java's
                # unsigned UTF-16 natural String order. No list value escapes.
                return min(collection_extrema_values) if method == "min" else max(collection_extrema_values)
        # Unproved target/factory roles retain the legacy dispatch fallthrough.
    if (method == "frequency"
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "Collections")):
        inputs = [arg for arg in args
                  if arg.type not in {"line_comment", "block_comment"}]
        if len(inputs) == 2:
            factory, sought = inputs
            factory_name = factory.child_by_field_name("name")
            factory_owner = factory.child_by_field_name("object")
            factory_args = factory.child_by_field_name("arguments")
            if (factory.type == "method_invocation" and factory_name is not None
                    and factory_name.text == b"asList" and factory_owner is not None
                    and _indexed_static_receiver_clear(
                        factory, factory_owner, factory_args, ext, "Arrays")
                    and factory_args is not None):
                elements = [arg for arg in factory_args.named_children
                            if arg.type not in {"line_comment", "block_comment"}]
                if len(elements) > 8:
                    return _REFUSE
                frequency_values: list[str] = []
                # Validate the sought element even when the list is empty.
                for literal in [*elements, sought]:
                    if (literal.type != "string_literal" or literal.has_error
                            or literal.has_changes
                            or not 2 <= literal.end_byte - literal.start_byte <= 4098):
                        return _REFUSE
                    value = _fold_basic_escaped_literal(literal, '"')
                    if (type(value) is not str or len(value) > 1024
                            or any(ord(char) > 127 for char in value)):
                        return _REFUSE
                    frequency_values.append(value)
                sought_value = frequency_values.pop()
                return sum(1 for value in frequency_values if value == sought_value)
        # Unproved target/factory roles retain the legacy dispatch fallthrough.
    if (method == "disjoint"
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "Collections")):
        inputs = [arg for arg in args
                  if arg.type not in {"line_comment", "block_comment"}]
        factories_clear = len(inputs) == 2
        for factory in (inputs if factories_clear else ()):
            factory_name = factory.child_by_field_name("name")
            factory_owner = factory.child_by_field_name("object")
            factory_args = factory.child_by_field_name("arguments")
            if (factory.type != "method_invocation" or factory_name is None
                    or factory_name.text != b"asList" or factory_owner is None
                    or not _indexed_static_receiver_clear(
                        factory, factory_owner, factory_args, ext, "Arrays")):
                factories_clear = False
                break
        # Failed standard-target proofs retain the original dispatch fallthrough.
        if factories_clear:
            lists = []
            for factory in inputs:
                factory_arguments = factory.child_by_field_name("arguments")
                if factory_arguments is None:
                    return _REFUSE
                elements = [arg for arg in factory_arguments.named_children
                            if arg.type not in {"line_comment", "block_comment"}]
                if len(elements) > 8:
                    return _REFUSE
                disjoint_values: list[str] = []
                for literal in elements:
                    if (literal.type != "string_literal" or literal.has_error
                            or literal.has_changes
                            or not 2 <= literal.end_byte - literal.start_byte <= 4098):
                        return _REFUSE
                    value = _fold_basic_escaped_literal(literal, '"')
                    if (type(value) is not str or len(value) > 1024
                            or any(ord(char) > 127 for char in value)):
                        return _REFUSE
                    disjoint_values.append(value)
                lists.append(disjoint_values)
            # Both complete inputs are known before empty/intersection shortcuts.
            # No list object or identity fact escapes this terminal relation.
            return not any(value in lists[1] for value in lists[0])
    if (method in {"compare", "compareUnsigned"}
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "Arrays")):
        inputs = [arg for arg in args
                  if arg.type not in {"line_comment", "block_comment"}]
        if len(inputs) != 2:
            return _REFUSE
        arrays = []
        for argument in inputs:
            if argument.has_error or argument.type != "array_creation_expression":
                return _REFUSE
            parts = [child for child in argument.named_children
                     if child.type not in {"line_comment", "block_comment"}]
            if (len(parts) != 3 or parts[0].type != "integral_type"
                    or parts[0].text != b"int" or parts[1].type != "dimensions"
                    or parts[1].text != b"[]" or parts[2].type != "array_initializer"):
                return _REFUSE
            elements = [child for child in parts[2].named_children
                        if child.type not in {"line_comment", "block_comment"}]
            if len(elements) > 64:
                return _REFUSE
            array_compare_values: list[int] = []
            for element in elements:
                literal = element
                if element.type == "unary_expression":
                    operator = element.child_by_field_name("operator")
                    literal = element.child_by_field_name("operand")
                    if operator is None or operator.text != b"-":
                        return _REFUSE
                if (literal is None or literal.has_error
                        or literal.type != "decimal_integer_literal"):
                    return _REFUSE
                raw = literal.text
                if (not isinstance(raw, bytes) or not 1 <= len(raw) <= 10
                        or any(byte not in b"0123456789" for byte in raw)
                        or (len(raw) > 1 and raw[0] == 48)
                        or not _shift_left_is_int(element)):
                    return _REFUSE
                value = _fold(element, resolve_name, depth + 1, array_resolver,
                              config_resolver, conduit_resolver, ext)
                if type(value) is not int or not _INT_MIN <= value <= _INT_MAX:
                    return _REFUSE
                array_compare_values.append(value)
            arrays.append(array_compare_values)
        # Validate BOTH complete inputs before first-difference/prefix results.
        array_compare_left, array_compare_right = arrays
        for first, second in zip(array_compare_left, array_compare_right):
            if method == "compareUnsigned":
                first, second = first & 0xFFFFFFFF, second & 0xFFFFFFFF
            if first != second:
                return (first > second) - (first < second)
        return len(array_compare_left) - len(array_compare_right)
    if (method == "mismatch"
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "Arrays")):
        inputs = [arg for arg in args
                  if arg.type not in {"line_comment", "block_comment"}]
        if len(inputs) != 2:
            return _REFUSE
        arrays = []
        for argument in inputs:
            if argument.has_error or argument.type != "array_creation_expression":
                return _REFUSE
            parts = [child for child in argument.named_children
                     if child.type not in {"line_comment", "block_comment"}]
            if (len(parts) != 3 or parts[0].type != "integral_type"
                    or parts[0].text != b"int" or parts[1].type != "dimensions"
                    or parts[1].text != b"[]" or parts[2].type != "array_initializer"):
                return _REFUSE
            elements = [child for child in parts[2].named_children
                        if child.type not in {"line_comment", "block_comment"}]
            if len(elements) > 64:
                return _REFUSE
            array_mismatch_values: list[int] = []
            for element in elements:
                literal = element
                if element.type == "unary_expression":
                    operator = element.child_by_field_name("operator")
                    literal = element.child_by_field_name("operand")
                    if operator is None or operator.text != b"-":
                        return _REFUSE
                if (literal is None or literal.has_error
                        or literal.type != "decimal_integer_literal"):
                    return _REFUSE
                raw = literal.text
                if (not isinstance(raw, bytes) or not 1 <= len(raw) <= 10
                        or any(byte not in b"0123456789" for byte in raw)
                        or (len(raw) > 1 and raw[0] == 48)
                        or not _shift_left_is_int(element)):
                    return _REFUSE
                value = _fold(element, resolve_name, depth + 1, array_resolver,
                              config_resolver, conduit_resolver, ext)
                if type(value) is not int or not _INT_MIN <= value <= _INT_MAX:
                    return _REFUSE
                array_mismatch_values.append(value)
            arrays.append(array_mismatch_values)
        # Validate BOTH complete inputs before any early-difference result.
        array_mismatch_left, array_mismatch_right = arrays
        for position, (first, second) in enumerate(zip(array_mismatch_left, array_mismatch_right)):
            if first != second:
                return position
        return -1 if len(array_mismatch_left) == len(array_mismatch_right) else min(len(array_mismatch_left), len(array_mismatch_right))
    if (method == "hashCode"
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "Arrays")):
        inputs = [arg for arg in args
                  if arg.type not in {"line_comment", "block_comment"}]
        if len(inputs) != 1:
            return _REFUSE
        arrays = []
        for argument in inputs:
            if argument.has_error or argument.type != "array_creation_expression":
                return _REFUSE
            parts = [child for child in argument.named_children
                     if child.type not in {"line_comment", "block_comment"}]
            if (len(parts) != 3 or parts[0].type != "integral_type"
                    or parts[0].text != b"int" or parts[1].type != "dimensions"
                    or parts[1].text != b"[]" or parts[2].type != "array_initializer"):
                return _REFUSE
            elements = [child for child in parts[2].named_children
                        if child.type not in {"line_comment", "block_comment"}]
            if len(elements) > 64:
                return _REFUSE
            array_hash_values: list[int] = []
            for element in elements:
                literal = element
                if element.type == "unary_expression":
                    operator = element.child_by_field_name("operator")
                    literal = element.child_by_field_name("operand")
                    if operator is None or operator.text != b"-":
                        return _REFUSE
                if (literal is None or literal.has_error
                        or literal.type != "decimal_integer_literal"):
                    return _REFUSE
                raw = literal.text
                if (not isinstance(raw, bytes) or not 1 <= len(raw) <= 10
                        or any(byte not in b"0123456789" for byte in raw)
                        or (len(raw) > 1 and raw[0] == 48)
                        or not _shift_left_is_int(element)):
                    return _REFUSE
                value = _fold(element, resolve_name, depth + 1, array_resolver,
                              config_resolver, conduit_resolver, ext)
                if type(value) is not int or not _INT_MIN <= value <= _INT_MAX:
                    return _REFUSE
                array_hash_values.append(value)
            arrays.append(array_hash_values)
        # Complete contents known; this is array content, never identity hash.
        value = 1
        for hash_element in arrays[0]:
            value = (31 * value + hash_element) & 0xFFFFFFFF
        return value if value <= _INT_MAX else value - 0x100000000
    if (method == "equals"
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "Arrays")):
        inputs = [arg for arg in args
                  if arg.type not in {"line_comment", "block_comment"}]
        if len(inputs) != 2:
            return _REFUSE
        arrays = []
        for argument in inputs:
            if argument.has_error or argument.type != "array_creation_expression":
                return _REFUSE
            parts = [child for child in argument.named_children
                     if child.type not in {"line_comment", "block_comment"}]
            if (len(parts) != 3 or parts[0].type != "integral_type"
                    or parts[0].text != b"int" or parts[1].type != "dimensions"
                    or parts[1].text != b"[]" or parts[2].type != "array_initializer"):
                return _REFUSE
            elements = [child for child in parts[2].named_children
                        if child.type not in {"line_comment", "block_comment"}]
            if len(elements) > 64:
                return _REFUSE
            array_equality_values: list[int] = []
            for element in elements:
                literal = element
                if element.type == "unary_expression":
                    operator = element.child_by_field_name("operator")
                    literal = element.child_by_field_name("operand")
                    if operator is None or operator.text != b"-":
                        return _REFUSE
                if (literal is None or literal.has_error
                        or literal.type != "decimal_integer_literal"):
                    return _REFUSE
                raw = literal.text
                if (not isinstance(raw, bytes) or not 1 <= len(raw) <= 10
                        or any(byte not in b"0123456789" for byte in raw)
                        or (len(raw) > 1 and raw[0] == 48)
                        or not _shift_left_is_int(element)):
                    return _REFUSE
                value = _fold(element, resolve_name, depth + 1, array_resolver,
                              config_resolver, conduit_resolver, ext)
                if type(value) is not int or not _INT_MIN <= value <= _INT_MAX:
                    return _REFUSE
                array_equality_values.append(value)
            arrays.append(array_equality_values)
        # Validate BOTH complete inputs before any length/mismatch shortcut.
        # Only the terminal boolean escapes; these are not array scalar values.
        return arrays[0] == arrays[1]
    if (method == "binarySearch"
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "Arrays")):
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if (len(actual_args) != 2 or actual_args[0].has_error
                or actual_args[0].type != "array_creation_expression"):
            return _REFUSE
        parts = [child for child in actual_args[0].named_children
                 if child.type not in {"line_comment", "block_comment"}]
        if (len(parts) != 3 or parts[0].type != "integral_type"
                or parts[0].text != b"int" or parts[1].type != "dimensions"
                or parts[1].text != b"[]" or parts[2].type != "array_initializer"):
            return _REFUSE
        elements = [child for child in parts[2].named_children
                    if child.type not in {"line_comment", "block_comment"}]
        if len(elements) > 32:
            return _REFUSE
        # All elements and the key have the same direct signed-int syntax.
        array_search_values: list[int] = []
        for element in elements + [actual_args[1]]:
            literal = element
            if element.type == "unary_expression":
                operator = element.child_by_field_name("operator")
                literal = element.child_by_field_name("operand")
                if operator is None or operator.text != b"-":
                    return _REFUSE
            if (literal is None or literal.has_error
                    or literal.type != "decimal_integer_literal"):
                return _REFUSE
            raw = literal.text
            if (not isinstance(raw, bytes) or not 1 <= len(raw) <= 10
                    or any(byte not in b"0123456789" for byte in raw)
                    or (len(raw) > 1 and raw[0] == 48)
                    or not _shift_left_is_int(element)):
                return _REFUSE
            value = _fold(element, resolve_name, depth + 1, array_resolver,
                          config_resolver, conduit_resolver, ext)
            if type(value) is not int or not _INT_MIN <= value <= _INT_MAX:
                return _REFUSE
            array_search_values.append(value)
        key = array_search_values.pop()
        if any(array_search_values[i - 1] >= array_search_values[i] for i in range(1, len(array_search_values))):
            return _REFUSE
        # Strict order makes the matching index unique. No array value escapes.
        for position, value in enumerate(array_search_values):
            if key == value:
                return position
            if key < value:
                return -(position + 1)
        return -(len(array_search_values) + 1)
    if (method == "hash"
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "Objects")):
        inputs = [arg for arg in args
                  if arg.type not in {"line_comment", "block_comment"}]
        if len(inputs) > 32:
            return _REFUSE
        result = 1
        for element in inputs:
            literal = element
            if element.type == "unary_expression":
                operator = element.child_by_field_name("operator")
                literal = element.child_by_field_name("operand")
                if operator is None or operator.text != b"-":
                    return _REFUSE
            if (literal is None or literal.has_error
                    or literal.type != "decimal_integer_literal"):
                return _REFUSE
            raw = literal.text
            if (not isinstance(raw, bytes) or not 1 <= len(raw) <= 10
                    or any(byte not in b"0123456789" for byte in raw)
                    or (len(raw) > 1 and raw[0] == 48)
                    or not _shift_left_is_int(element)):
                return _REFUSE
            value = _fold(element, resolve_name, depth + 1, array_resolver,
                          config_resolver, conduit_resolver, ext)
            if type(value) is not int or not _INT_MIN <= value <= _INT_MAX:
                return _REFUSE
            # Integer.hashCode is its int value; Objects.hash starts at one.
            result = (31 * result + value) & 0xFFFFFFFF
        return result if result <= _INT_MAX else result - 0x100000000
    if (method == "toString"
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "Arrays")):
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if (len(actual_args) != 1 or actual_args[0].has_error
                or actual_args[0].type != "array_creation_expression"):
            return _REFUSE
        parts = [child for child in actual_args[0].named_children
                 if child.type not in {"line_comment", "block_comment"}]
        if (len(parts) != 3 or parts[0].type != "integral_type"
                or parts[0].text != b"int" or parts[1].type != "dimensions"
                or parts[1].text != b"[]" or parts[2].type != "array_initializer"):
            return _REFUSE
        elements = [child for child in parts[2].named_children
                    if child.type not in {"line_comment", "block_comment"}]
        # Preflight the worst-case signed-int32 width before any folding.
        if len(elements) > 32 or 2 + 11 * len(elements) + 2 * max(0, len(elements) - 1) > 512:
            return _REFUSE
        array_string_values: list[str] = []
        for element in elements:
            literal = element
            if element.type == "unary_expression":
                operator = element.child_by_field_name("operator")
                literal = element.child_by_field_name("operand")
                if operator is None or operator.text != b"-":
                    return _REFUSE
            if (literal is None or literal.has_error
                    or literal.type != "decimal_integer_literal"):
                return _REFUSE
            raw = literal.text
            if (not isinstance(raw, bytes) or not 1 <= len(raw) <= 10
                    or any(byte not in b"0123456789" for byte in raw)
                    or (len(raw) > 1 and raw[0] == 48)
                    or not _shift_left_is_int(element)):
                return _REFUSE
            value = _fold(element, resolve_name, depth + 1, array_resolver,
                          config_resolver, conduit_resolver, ext)
            if type(value) is not int or not _INT_MIN <= value <= _INT_MAX:
                return _REFUSE
            array_string_values.append(str(value))
        # Internal bounded pieces only; no public array/aggregate scalar.
        return "[" + ", ".join(array_string_values) + "]"
    if method == "toString" and obj.type == "method_invocation":
        factory_name = obj.child_by_field_name("name")
        factory_owner = obj.child_by_field_name("object")
        factory_args = obj.child_by_field_name("arguments")
        duration_units = {b"ofSeconds": "S", b"ofMinutes": "M", b"ofHours": "H"}
        if (factory_name is not None and factory_name.text in duration_units
                and factory_owner is not None and factory_args is not None
                and _indexed_static_receiver_clear(
                    obj, factory_owner, factory_args, ext, "Duration")):
            if (node.has_error or args_node is None or args_node.has_error
                    or any(arg.type not in {"line_comment", "block_comment"}
                           for arg in args)):
                return _REFUSE
            inputs = [arg for arg in factory_args.named_children
                      if arg.type not in {"line_comment", "block_comment"}]
            if (len(inputs) != 1 or inputs[0].has_error
                    or inputs[0].type != "decimal_integer_literal"):
                return _REFUSE
            raw = inputs[0].text
            if (not isinstance(raw, bytes) or not 1 <= len(raw) <= 2
                    or any(byte not in b"0123456789" for byte in raw)
                    or (len(raw) > 1 and raw[0] == 48)):
                return _REFUSE
            amount = int(raw)
            if amount > 59:
                return _REFUSE
            # Only ISO text for this closed unit/range, never a Duration value.
            if amount == 0:
                return "PT0S"
            return "PT" + str(amount) + duration_units[factory_name.text]
    # Content projection only: the authentic field owner is proved using
    # its actual AST nodes. No Charset object or synthetic call is folded.
    if method == "name" and obj.type == "field_access":
        charset_owner = obj.child_by_field_name("object")
        charset_field = obj.child_by_field_name("field")
        if (charset_owner is not None and charset_field is not None
                and charset_field.type == "identifier"
                and _indexed_static_receiver_clear(
                    node, charset_owner, charset_field, ext, "StandardCharsets")):
            names = {b"US_ASCII": "US-ASCII", b"ISO_8859_1": "ISO-8859-1",
                     b"UTF_8": "UTF-8", b"UTF_16BE": "UTF-16BE",
                     b"UTF_16LE": "UTF-16LE", b"UTF_16": "UTF-16"}
            if (obj.has_error or args_node is None or args_node.has_error
                    or args or charset_field.text not in names):
                return _REFUSE
            return names[charset_field.text]
    if method == "toString" and obj.type == "method_invocation":
        power_name = obj.child_by_field_name("name")
        creation = obj.child_by_field_name("object")
        power_args = obj.child_by_field_name("arguments")
        if (power_name is not None and power_name.text == b"pow"
                and creation is not None
                and _indexed_constructor_type_clear(creation, ext, "BigInteger")):
            if (node.has_error or args_node is None or args_node.has_error
                    or any(arg.type not in {"line_comment", "block_comment"}
                           for arg in args)
                    or power_args is None or power_args.has_error):
                return _REFUSE
            constructor_args = creation.child_by_field_name("arguments")
            if constructor_args is None:
                return _REFUSE
            inputs = [arg for arg in constructor_args.named_children
                      if arg.type not in {"line_comment", "block_comment"}]
            exponents = [arg for arg in power_args.named_children
                         if arg.type not in {"line_comment", "block_comment"}]
            if (len(inputs) != 1 or inputs[0].has_error
                    or inputs[0].type != "string_literal"
                    or len(exponents) != 1 or exponents[0].has_error
                    or exponents[0].type != "decimal_integer_literal"):
                return _REFUSE
            raw = inputs[0].text
            exponent = exponents[0].text
            # Bound and validate before int conversion or multiplication.
            # At most nine base digits and exponent eight give <=72 digits.
            if (not isinstance(raw, bytes) or not 3 <= len(raw) <= 11
                    or raw[:1] != b'"' or raw[-1:] != b'"'
                    or not isinstance(exponent, bytes) or len(exponent) != 1
                    or exponent not in b"012345678"):
                return _REFUSE
            power_digits = raw[1:-1]
            if (any(byte not in b"0123456789" for byte in power_digits)
                    or (len(power_digits) > 1 and power_digits[0] == 48)):
                return _REFUSE
            base = int(power_digits)
            result = 1
            for _ in range(exponent[0] - 48):
                result *= base
            # Only terminal decimal String content, never a BigInteger value.
            return str(result)
    if method in {"getScheme", "getHost", "getPath"} and obj.type == "method_invocation":
        factory_name = obj.child_by_field_name("name")
        factory_obj = obj.child_by_field_name("object")
        factory_args = obj.child_by_field_name("arguments")
        # Only a proved standard URI factory enters this terminal adapter.
        # Unproved/custom targets retain the original call-summary fallthrough.
        if (factory_name is not None and factory_name.text == b"create"
                and factory_obj is not None and factory_args is not None
                and _indexed_static_receiver_clear(
                    obj, factory_obj, factory_args, ext, "URI")):
            if (node.has_error or args_node is None or args_node.has_error
                    or any(arg.type not in {"line_comment", "block_comment"}
                           for arg in args)):
                return _REFUSE
            inputs = [arg for arg in factory_args.named_children
                      if arg.type not in {"line_comment", "block_comment"}]
            if len(inputs) != 1 or inputs[0].type != "string_literal" or inputs[0].has_error:
                return _REFUSE
            raw = inputs[0].text
            if (not isinstance(raw, bytes) or not 2 <= len(raw) <= 4098
                    or raw[:1] != b'"' or raw[-1:] != b'"'):
                return _REFUSE
            uri_text = raw[1:-1]
            scheme, separator, remainder = uri_text.partition(b"://")
            if separator != b"://" or scheme not in {b"http", b"https"}:
                return _REFUSE
            host, slash, tail = remainder.partition(b"/")
            if slash != b"/" or not 1 <= len(host) <= 253:
                return _REFUSE
            # A closed server-host subset: no userinfo, port, numeric IP,
            # Unicode, escaped bytes or ambiguous authority interpretation.
            labels = host.split(b".")
            if any(not 1 <= len(label) <= 63
                   or not 97 <= label[0] <= 122
                   or label[-1] not in b"abcdefghijklmnopqrstuvwxyz0123456789"
                   or any(byte not in b"abcdefghijklmnopqrstuvwxyz0123456789-"
                          for byte in label) for label in labels):
                return _REFUSE
            # With no percent escapes, query or fragment, decoded getPath
            # is exactly this absolute ASCII path; no normalization occurs.
            if any(byte not in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/"
                   for byte in tail):
                return _REFUSE
            if method == "getScheme":
                return scheme.decode("ascii")
            if method == "getHost":
                return host.decode("ascii")
            return "/" + tail.decode("ascii")
    if method == "toString" and obj.type == "method_invocation":
        factory_name = obj.child_by_field_name("name")
        factory_obj = obj.child_by_field_name("object")
        factory_args = obj.child_by_field_name("arguments")
        # Enter only on a proved standard UUID target. Otherwise preserve
        # old String.toString / custom source-summary fallthrough exactly.
        if (factory_name is not None and factory_name.text == b"fromString"
                and factory_obj is not None and factory_args is not None
                and _indexed_static_receiver_clear(
                    obj, factory_obj, factory_args, ext, "UUID")):
            if (node.has_error or args_node is None or args_node.has_error
                    or any(arg.type not in {"line_comment", "block_comment"}
                           for arg in args)):
                return _REFUSE
            inputs = [arg for arg in factory_args.named_children
                      if arg.type not in {"line_comment", "block_comment"}]
            if len(inputs) != 1 or inputs[0].type != "string_literal" or inputs[0].has_error:
                return _REFUSE
            raw = inputs[0].text
            if (not isinstance(raw, bytes) or len(raw) != 38
                    or raw[:1] != b'"' or raw[-1:] != b'"'):
                return _REFUSE
            uuid_text = raw[1:-1]
            separators = {8, 13, 18, 23}
            if any((byte != 45 if index in separators else
                    byte not in b"0123456789abcdefABCDEF")
                   for index, byte in enumerate(uuid_text)):
                return _REFUSE
            # Only canonical 8-4-4-4-12 syntax, no UUID object scalar.
            # Output is always exactly 36 ASCII characters.
            return uuid_text.decode("ascii").lower()
    if method in {"isNaN", "isInfinite", "isFinite"}:
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Double"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 1:
            return _REFUSE
        category = _closed_double_category(actual_args[0], ext)
        if category is None:
            return _REFUSE
        return category == {"isNaN": "nan", "isInfinite": "infinite",
                            "isFinite": "finite"}[method]
    if (method == "hashCode"
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "Boolean")):
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 1 or not _boolean_literal_syntax(actual_args[0]):
            return _REFUSE
        value = _fold(actual_args[0], resolve_name, depth + 1, array_resolver,
                      config_resolver, conduit_resolver, ext)
        if type(value) is not bool:
            return _REFUSE
        # Closed primitive overload only; not boxed or generic object hashing.
        return 1231 if value else 1237
    if method in {"logicalAnd", "logicalOr", "logicalXor"}:
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Boolean"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 2 or not all(_boolean_literal_syntax(arg) for arg in actual_args):
            return _REFUSE
        # These are eager method arguments, not Java &&/|| operators. Both
        # source-proven literal operands must independently fold to bool.
        logical_values = [_fold(arg, resolve_name, depth + 1, array_resolver,
                        config_resolver, conduit_resolver, ext)
                  for arg in actual_args]
        if any(type(value) is not bool for value in logical_values):
            return _REFUSE
        logical_left, logical_right = logical_values
        if method == "logicalAnd":
            return logical_left and logical_right
        if method == "logicalOr":
            return logical_left or logical_right
        return logical_left != logical_right
    if (method == "digit"
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "Character")):
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 2:
            return _REFUSE
        digit_values: list[int] = []
        for position, argument in enumerate(actual_args):
            if position == 0 and argument.type == "character_literal":
                value = _fold(argument, resolve_name, depth + 1, array_resolver,
                              config_resolver, conduit_resolver, ext)
                if type(value) is not _JavaChar or len(value) != 1 or ord(value) > 127:
                    return _REFUSE
                digit_values.append(ord(value))
                continue
            literal = argument
            if argument.type == "unary_expression":
                operator = argument.child_by_field_name("operator")
                literal = argument.child_by_field_name("operand")
                if operator is None or operator.text != b"-":
                    return _REFUSE
            if (literal is None or literal.has_error
                    or literal.type != "decimal_integer_literal"):
                return _REFUSE
            raw = literal.text
            if (not isinstance(raw, bytes) or not 1 <= len(raw) <= 10
                    or any(byte not in b"0123456789" for byte in raw)
                    or (len(raw) > 1 and raw[0] == 48)
                    or not _shift_left_is_int(argument)):
                return _REFUSE
            value = _fold(argument, resolve_name, depth + 1, array_resolver,
                          config_resolver, conduit_resolver, ext)
            if type(value) is not int or not _INT_MIN <= value <= _INT_MAX:
                return _REFUSE
            if position == 0 and not 0 <= value <= 127:
                return _REFUSE
            digit_values.append(value)
        # Validate BOTH known operands even when the radix is invalid.
        code, radix = digit_values
        if not 2 <= radix <= 36:
            return -1
        if 48 <= code <= 57:
            digit = code - 48
        elif 65 <= code <= 90:
            digit = code - 65 + 10
        elif 97 <= code <= 122:
            digit = code - 97 + 10
        else:
            return -1
        return digit if digit < radix else -1
    if method in {"isDigit", "isLetter", "isLetterOrDigit"}:
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Character"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if (len(actual_args) != 1 or actual_args[0].has_error
                or actual_args[0].type != "character_literal"):
            return _REFUSE
        value = _fold(actual_args[0], resolve_name, depth + 1, array_resolver,
                      config_resolver, conduit_resolver, ext)
        if type(value) is not _JavaChar or len(value) != 1 or ord(value) > 127:
            return _REFUSE
        code = ord(value)
        digit = 48 <= code <= 57
        letter = 65 <= code <= 90 or 97 <= code <= 122
        if method == "isDigit":
            return digit
        if method == "isLetter":
            return letter
        return letter or digit
    if method in {"quote", "quoteReplacement"}:
        type_name = "Pattern" if method == "quote" else "Matcher"
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, type_name):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if (len(actual_args) != 1 or actual_args[0].has_error
                or actual_args[0].type != "string_literal"):
            return _REFUSE
        value = _fold(actual_args[0], resolve_name, depth + 1, array_resolver,
                      config_resolver, conduit_resolver, ext)
        if type(value) is not str or len(value) > 4096 or not value.isascii():
            return _REFUSE
        if method == "quote":
            # Backslash-free content cannot contain Pattern's closing \E.
            if "\\" in value or len(value) + 4 > 4096:
                return _REFUSE
            return "\\Q" + value + "\\E"
        output_size = len(value) + value.count("\\") + value.count("$")
        if output_size > 4096:
            return _REFUSE
        pieces = []
        for char in value:
            if char in "\\$":
                pieces.append("\\")
            pieces.append(char)
        return "".join(pieces)
    if method == "toIntExact":
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Math"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 1:
            return _REFUSE
        return _decimal_long_to_int(actual_args[0])
    if (method in {"toUpperCase", "toLowerCase"}
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "Character")):
        # Shared names also belong to String. Failed Character target proof
        # MUST fall through to the unchanged String receiver path below.
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if (len(actual_args) != 1 or actual_args[0].has_error
                or actual_args[0].type != "character_literal"):
            return _REFUSE
        value = _fold(actual_args[0], resolve_name, depth + 1, array_resolver,
                      config_resolver, conduit_resolver, ext)
        if type(value) is not _JavaChar or len(value) != 1 or ord(value) > 127:
            return _REFUSE
        code = ord(value)
        if method == "toUpperCase" and 97 <= code <= 122:
            code -= 32
        elif method == "toLowerCase" and 65 <= code <= 90:
            code += 32
        return _JavaChar(chr(code))
    if method in {"checkIndex", "checkFromToIndex", "checkFromIndexSize"}:
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Objects"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        arity = 2 if method == "checkIndex" else 3
        if len(actual_args) != arity or not all(
                _shift_left_is_int(arg) for arg in actual_args):
            return _REFUSE
        index_check_values = [_fold(arg, resolve_name, depth + 1, array_resolver,
                        config_resolver, conduit_resolver, ext)
                  for arg in actual_args]
        if any(type(value) is not int or not _INT_MIN <= value <= _INT_MAX
               for value in index_check_values):
            return _REFUSE
        if method == "checkIndex":
            index, length = index_check_values
            return index if 0 <= index < length else _REFUSE
        start, bound, length = index_check_values
        if method == "checkFromToIndex":
            return start if 0 <= start <= bound <= length else _REFUSE
        # Subtraction retains the mathematical range condition without a
        # Java signed-int start+size overflow or a guessed wraparound result.
        return start if (start >= 0 and bound >= 0 and length >= 0
                         and start <= length - bound) else _REFUSE
    if method == "encode":
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "URLEncoder"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 2:
            return _REFUSE
        url_encode_values = [_fold(arg, resolve_name, depth + 1, array_resolver,
                        config_resolver, conduit_resolver, ext)
                  for arg in actual_args]
        text, charset = url_encode_values
        if (type(text) is not str or len(text) > 4096 or not text.isascii()
                or type(charset) is not str or charset != "UTF-8"):
            return _REFUSE
        safe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-*_"
        output_size = sum(1 if char in safe or char == " " else 3 for char in text)
        if output_size > 4096:
            return _REFUSE
        digits = "0123456789ABCDEF"
        pieces = []
        for char in text:
            if char in safe:
                pieces.append(char)
            elif char == " ":
                pieces.append("+")
            else:
                code = ord(char)
                pieces.append("%" + digits[code >> 4] + digits[code & 15])
        return "".join(pieces)
    if method == "formatHex":
        # Default-format source adapter only; no formatter/byte-array value.
        if obj.type != "method_invocation":
            return _REFUSE
        factory_name = obj.child_by_field_name("name")
        factory_obj = obj.child_by_field_name("object")
        factory_args = obj.child_by_field_name("arguments")
        if (factory_name is None or factory_name.text != b"of"
                or factory_obj is None or factory_args is None
                or not _indexed_static_receiver_clear(
                    node, factory_obj, factory_args, ext, "HexFormat")):
            return _REFUSE
        factory_values = [arg for arg in factory_args.named_children
                          if arg.type not in {"line_comment", "block_comment"}]
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if factory_values or len(actual_args) != 1:
            return _REFUSE
        conversion = actual_args[0]
        if conversion.type != "method_invocation" or conversion.has_error:
            return _REFUSE
        conversion_name = conversion.child_by_field_name("name")
        literal = conversion.child_by_field_name("object")
        conversion_args = conversion.child_by_field_name("arguments")
        if (conversion_name is None or conversion_name.text != b"getBytes"
                or literal is None or literal.type != "string_literal"
                or literal.has_error or conversion_args is None or conversion_args.has_error):
            return _REFUSE
        charset_args = [arg for arg in conversion_args.named_children
                        if arg.type not in {"line_comment", "block_comment"}]
        if len(charset_args) != 1 or charset_args[0].type != "string_literal":
            return _REFUSE
        text = _fold(literal, resolve_name, depth + 1, array_resolver,
                     config_resolver, conduit_resolver, ext)
        charset = _fold(charset_args[0], resolve_name, depth + 1, array_resolver,
                        config_resolver, conduit_resolver, ext)
        if (type(text) is not str or len(text) > 4096 or not text.isascii()
                or type(charset) is not str or charset != "UTF-8"
                or len(text) * 2 > 4096):
            return _REFUSE
        # All three source calls and charset/value guards precede empty output.
        digits = "0123456789abcdef"
        pieces = []
        for char in text:
            value = ord(char)
            pieces.extend((digits[value >> 4], digits[value & 15]))
        return "".join(pieces)
    if method == "encodeToString":
        # A direct source adapter only: no Encoder object or byte[] value is
        # introduced into the scalar folder's public domain.
        if obj.type != "method_invocation":
            return _REFUSE
        factory_name = obj.child_by_field_name("name")
        factory_obj = obj.child_by_field_name("object")
        factory_args = obj.child_by_field_name("arguments")
        if (factory_name is None or factory_name.text != b"getEncoder"
                or factory_obj is None or factory_args is None
                or not _indexed_static_receiver_clear(node, factory_obj, factory_args, ext, "Base64")):
            return _REFUSE
        factory_values = [arg for arg in factory_args.named_children
                          if arg.type not in {"line_comment", "block_comment"}]
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if factory_values or len(actual_args) != 1:
            return _REFUSE
        conversion = actual_args[0]
        if conversion.type != "method_invocation" or conversion.has_error:
            return _REFUSE
        conversion_name = conversion.child_by_field_name("name")
        literal = conversion.child_by_field_name("object")
        conversion_args = conversion.child_by_field_name("arguments")
        if (conversion_name is None or conversion_name.text != b"getBytes"
                or literal is None or literal.type != "string_literal"
                or literal.has_error or conversion_args is None or conversion_args.has_error):
            return _REFUSE
        charset_args = [arg for arg in conversion_args.named_children
                        if arg.type not in {"line_comment", "block_comment"}]
        if len(charset_args) != 1 or charset_args[0].type != "string_literal":
            return _REFUSE
        text = _fold(literal, resolve_name, depth + 1, array_resolver,
                     config_resolver, conduit_resolver, ext)
        charset = _fold(charset_args[0], resolve_name, depth + 1, array_resolver,
                        config_resolver, conduit_resolver, ext)
        if (type(text) is not str or len(text) > 4096 or not text.isascii()
                or type(charset) is not str or charset != "UTF-8"):
            return _REFUSE
        size = ((len(text) + 2) // 3) * 4
        if size > 4096:
            return _REFUSE
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        pieces = []
        for start in range(0, len(text), 3):
            count = min(3, len(text) - start)
            bits = ord(text[start]) << 16
            if count > 1:
                bits |= ord(text[start + 1]) << 8
            if count > 2:
                bits |= ord(text[start + 2])
            pieces.extend((alphabet[(bits >> 18) & 63], alphabet[(bits >> 12) & 63],
                           alphabet[(bits >> 6) & 63] if count > 1 else "=",
                           alphabet[bits & 63] if count > 2 else "="))
        return "".join(pieces)
    if method == "compareTo" and obj.type == "object_creation_expression":
        # Only direct standard constructors are represented by this adapter.
        # Ordinary String.compareTo receivers retain the existing path below.
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if (len(actual_args) != 1 or not _indexed_constructor_type_clear(obj, ext)
                or not _indexed_constructor_type_clear(actual_args[0], ext)):
            return _REFUSE
        decimals = []
        for creation in (obj, actual_args[0]):
            constructor_args = creation.child_by_field_name("arguments")
            if constructor_args is None:
                return _REFUSE
            arguments = [arg for arg in constructor_args.named_children
                         if arg.type not in {"line_comment", "block_comment"}]
            if len(arguments) != 1:
                return _REFUSE
            parts = _ascii_decimal_literal_parts(arguments[0], resolve_name, depth,
                                                array_resolver, config_resolver,
                                                conduit_resolver, ext)
            if parts is None:
                return _REFUSE
            decimals.append(parts)
        (decimal_left, left_scale), (decimal_right, right_scale) = decimals
        aligned_left = decimal_left * (10 ** right_scale)
        aligned_right = decimal_right * (10 ** left_scale)
        return (aligned_left > aligned_right) - (aligned_left < aligned_right)
    if (method == "valueOf"
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "String")):
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) == 1 and actual_args[0].type == "method_invocation":
            terminal = actual_args[0]
            terminal_name = terminal.child_by_field_name("name")
            terminal_args = terminal.child_by_field_name("arguments")
            stream = terminal.child_by_field_name("object")
            if (terminal_name is not None and terminal_name.text == b"count"
                    and terminal_args is not None and not terminal_args.has_error
                    and not [arg for arg in terminal_args.named_children
                             if arg.type not in {"line_comment", "block_comment"}]
                    and stream is not None and stream.type == "method_invocation"):
                stream_name = stream.child_by_field_name("name")
                stream_args = stream.child_by_field_name("arguments")
                literal = stream.child_by_field_name("object")
                if (stream_name is not None and stream_name.text == b"lines"
                        and stream_args is not None and not stream_args.has_error
                        and not [arg for arg in stream_args.named_children
                                 if arg.type not in {"line_comment", "block_comment"}]
                        and literal is not None and literal.type == "string_literal"
                        and not literal.has_error):
                    text = _fold(literal, resolve_name, depth + 1, array_resolver,
                                 config_resolver, conduit_resolver, ext)
                    if type(text) is not str or len(text) > 4096 or not text.isascii():
                        return _REFUSE
                    # Java lines uses LF/CR/CRLF only. Empty input has no
                    # lines; a final terminator adds no extra empty line.
                    count = position = 0
                    while position < len(text):
                        count += 1
                        while position < len(text) and text[position] not in "\r\n":
                            position += 1
                        if position < len(text):
                            if (text[position] == "\r" and position + 1 < len(text)
                                    and text[position + 1] == "\n"):
                                position += 2
                            else:
                                position += 1
                    # A stream/count object or long never enters scalar fold.
                    return str(count)
        # Unrecognized shapes retain the original valueOf path below.
    if method == "indent" and obj.type == "string_literal":
        if (ext is None or ext.receiver_is_value is None
                or not _string_valueof_pattern_clear(node)):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 1:
            return _REFUSE
        syntax = actual_args[0]
        signed_syntax: Node | None = syntax
        if syntax.type == "unary_expression":
            operator = syntax.child_by_field_name("operator")
            if operator is None or operator.type not in {"+", "-"}:
                return _REFUSE
            signed_syntax = syntax.child_by_field_name("operand")
        if (signed_syntax is None or signed_syntax.type not in {"decimal_integer_literal", "hex_integer_literal",
                "octal_integer_literal", "binary_integer_literal"}
                or not _shift_left_is_int(actual_args[0])):
            return _REFUSE
        text = _fold(obj, resolve_name, depth + 1, array_resolver,
                     config_resolver, conduit_resolver, ext)
        amount = _fold(actual_args[0], resolve_name, depth + 1, array_resolver,
                       config_resolver, conduit_resolver, ext)
        if (type(text) is not str or len(text) > 4096 or not text.isascii()
                or type(amount) is not int or not -64 <= amount <= 64):
            return _REFUSE
        whitespace = "\t\n\v\f\r\x1c\x1d\x1e\x1f "
        records = []
        position = output_size = 0
        while position < len(text):
            start = position
            while position < len(text) and text[position] not in "\r\n":
                position += 1
            end = position
            if position < len(text):
                if (text[position] == "\r" and position + 1 < len(text)
                        and text[position + 1] == "\n"):
                    position += 2
                else:
                    position += 1
            removed = 0
            if amount < 0:
                while start < end and removed < -amount and text[start] in whitespace:
                    start += 1
                    removed += 1
            output_size += end - start + max(amount, 0) + 1
            if output_size > 4096:
                return _REFUSE
            records.append((start, end))
        # Bounds precede all result slices/prefix allocation. Each existing
        # Java line gets one LF; empty input has no lines/output.
        prefix = " " * max(amount, 0)
        return "".join(prefix + text[start:end] + "\n" for start, end in records)
    if (method == "valueOf"
            and _indexed_static_receiver_clear(node, obj, args_node, ext, "String")):
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) == 1 and actual_args[0].type == "method_invocation":
            terminal = actual_args[0]
            terminal_name = terminal.child_by_field_name("name")
            terminal_args = terminal.child_by_field_name("arguments")
            stream = terminal.child_by_field_name("object")
            if (terminal_name is not None and terminal_name.text == b"sum"
                    and terminal_args is not None and not terminal_args.has_error
                    and not [arg for arg in terminal_args.named_children
                             if arg.type not in {"line_comment", "block_comment"}]
                    and stream is not None and stream.type == "method_invocation"):
                stream_name = stream.child_by_field_name("name")
                stream_args = stream.child_by_field_name("arguments")
                literal = stream.child_by_field_name("object")
                if (stream_name is not None and stream_name.text == b"chars"
                        and stream_args is not None and not stream_args.has_error
                        and not [arg for arg in stream_args.named_children
                                 if arg.type not in {"line_comment", "block_comment"}]
                        and literal is not None and literal.type == "string_literal"
                        and not literal.has_error):
                    text = _fold(literal, resolve_name, depth + 1, array_resolver,
                                 config_resolver, conduit_resolver, ext)
                    if type(text) is not str or len(text) > 4096 or not text.isascii():
                        return _REFUSE
                    # ASCII is one UTF-16 unit per character. The complete
                    # reduction is <=4096*127=520192, so int sum cannot wrap.
                    total = 0
                    for character in text:
                        total += ord(character)
                    return str(total)  # No Stream/int terminal scalar exported.
        # Unrecognized shapes retain every original valueOf path below.
    if method == "requireNonNullElse":
        # Content only for two known String/direct-null arguments. Verify
        # both eagerly: a non-null first value cannot hide an unknown default.
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Objects"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 2:
            return _REFUSE
        nonnull_else_values: list[str | None] = []
        for argument in actual_args:
            if argument.type == "null_literal":
                nonnull_else_values.append(None)  # Local proof bit, never a folded null value.
                continue
            value = _fold(argument, resolve_name, depth + 1, array_resolver,
                          config_resolver, conduit_resolver, ext)
            if (type(value) is not str or len(value) > 4096
                    or len(_utf16_units(value)) > 4096):
                return _REFUSE
            nonnull_else_values.append(value)
        nonnull_first, default = nonnull_else_values
        if nonnull_first is not None:
            return nonnull_first
        return default if default is not None else _REFUSE
    if method == "requireNonNull":
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Objects"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) not in (1, 2):
            return _REFUSE
        nonnull_values = [_fold(arg, resolve_name, depth + 1, array_resolver,
                        config_resolver, conduit_resolver, ext)
                  for arg in actual_args]
        # Only known non-null Strings, optionally with a known String message.
        # Do not infer the Supplier overload, boxed values, null or TF content.
        if any(type(value) is not str or len(value) > 4096 for value in nonnull_values):
            return _REFUSE
        if any(len(_utf16_units(value)) > 4096 for value in nonnull_values):
            return _REFUSE
        return nonnull_values[0]
    if method in {"addExact", "subtractExact", "multiplyExact",
                  "incrementExact", "decrementExact", "negateExact"}:
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Math"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        arity = 2 if method in {"addExact", "subtractExact", "multiplyExact"} else 1
        if len(actual_args) != arity or not all(
                _shift_left_is_int(arg) for arg in actual_args):
            return _REFUSE
        exact_math_values = [_fold(arg, resolve_name, depth + 1, array_resolver,
                        config_resolver, conduit_resolver, ext)
                  for arg in actual_args]
        if any(type(value) is not int or not _INT_MIN <= value <= _INT_MAX
               for value in exact_math_values):
            return _REFUSE
        if method == "addExact":
            result = exact_math_values[0] + exact_math_values[1]
        elif method == "subtractExact":
            result = exact_math_values[0] - exact_math_values[1]
        elif method == "multiplyExact":
            result = exact_math_values[0] * exact_math_values[1]
        elif method == "incrementExact":
            result = exact_math_values[0] + 1
        elif method == "decrementExact":
            result = exact_math_values[0] - 1
        else:
            result = -exact_math_values[0]
        # Checked JDK arithmetic throws on overflow; never wrap or return a
        # known value for that exceptional case. Operands bound work to int32.
        return result if _INT_MIN <= result <= _INT_MAX else _REFUSE
    if method in {"format", "formatted"}:
        if (node.has_error or args_node is None or args_node.has_error
                or ext is None or ext.receiver_is_value is None
                or not _string_valueof_pattern_clear(node)):
            return _REFUSE
        root = node
        for _ in range(64):
            if root.parent is None:
                break
            root = root.parent
        else:
            return _REFUSE
        if root.end_byte - root.start_byte > 65536:
            return _REFUSE
        raw = root.text
        if (not isinstance(raw, bytes) or b"\\u" in raw
                or any(byte not in (9, 10, 13) and not 32 <= byte <= 126 for byte in raw)):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if method == "format":
            if (not _indexed_static_receiver_clear(node, obj, args_node, ext, "String")
                    or not 1 <= len(actual_args) <= 33):
                return _REFUSE
            template_node, *value_nodes = actual_args
        else:
            if len(actual_args) > 32:
                return _REFUSE
            template_node, value_nodes = obj, actual_args
        template = _fold(template_node, resolve_name, depth + 1, array_resolver,
                         config_resolver, conduit_resolver, ext)
        format_values = [_fold(argument, resolve_name, depth + 1, array_resolver,
                        config_resolver, conduit_resolver, ext)
                  for argument in value_nodes]
        return _ascii_string_template(template, format_values)
    if method == "join":
        # One bounded String-content domain: a known ASCII delimiter and
        # zero through eight known ASCII String elements. Never model the
        # array/Iterable overloads, null conversion or object identity.
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "String"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if not 1 <= len(actual_args) <= 9:
            return _REFUSE
        join_values = [_fold(argument, resolve_name, depth + 1, array_resolver,
                        config_resolver, conduit_resolver, ext)
                  for argument in actual_args]
        if any(type(value) is not str or len(value) > 4096
               or not value.isascii() for value in join_values):
            return _REFUSE
        delimiter, *join_elements = join_values
        size = sum(len(join_element) for join_element in join_elements)
        size += len(delimiter) * max(0, len(join_elements) - 1)
        if size > 4096:
            return _REFUSE  # Bound output before allocating joined content.
        return delimiter.join(join_elements)
    if method in {"toString", "toUnsignedString"} and obj.type == "identifier" and obj.text == b"Integer":
        # One explicit-radix int32 representation domain. The existing
        # String.toString arm remains unchanged for genuine String receivers.
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Integer"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 2 or not all(_shift_left_is_int(arg) for arg in actual_args):
            return _REFUSE
        radix_values = [_fold(arg, resolve_name, depth + 1, array_resolver,
                        config_resolver, conduit_resolver, ext)
                  for arg in actual_args]
        if any(type(value) is not int or not _INT_MIN <= value <= _INT_MAX
               for value in radix_values):
            return _REFUSE
        value, radix = radix_values
        if not 2 <= radix <= 36:
            return _REFUSE  # JDK defaults outside range are not this subset.
        negative = method == "toString" and value < 0
        magnitude = -value if negative else value
        if method == "toUnsignedString":
            magnitude = value & 0xFFFFFFFF
        if magnitude == 0:
            return "0"
        digits = "0123456789abcdefghijklmnopqrstuvwxyz"
        radix_result: list[str] = []
        for _ in range(32):
            magnitude, digit = divmod(magnitude, radix)
            radix_result.append(digits[digit])
            if magnitude == 0:
                return ("-" if negative else "") + "".join(reversed(radix_result))
        return _REFUSE
    if method == "signum":
        # Unary signed-int sign extraction is a separate closed library call.
        # Source typing and authentic indexed owner proof precede scalar math.
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Integer"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 1 or not _shift_left_is_int(actual_args[0]):
            return _REFUSE
        value = _fold(actual_args[0], resolve_name, depth + 1, array_resolver,
                      config_resolver, conduit_resolver, ext)
        if type(value) is not int or not _INT_MIN <= value <= _INT_MAX:
            return _REFUSE
        return (value > 0) - (value < 0)
    if method in {"compare", "compareUnsigned"}:
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Integer"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 2 or not all(
                _shift_left_is_int(arg) for arg in actual_args):
            return _REFUSE
        integer_compare_values = [_fold(arg, resolve_name, depth + 1, array_resolver,
                        config_resolver, conduit_resolver, ext)
                  for arg in actual_args]
        if any(type(value) is not int or not _INT_MIN <= value <= _INT_MAX
               for value in integer_compare_values):
            return _REFUSE
        integer_compare_left, integer_compare_right = integer_compare_values
        if method == "compareUnsigned":
            integer_compare_left, integer_compare_right = integer_compare_left & 0xFFFFFFFF, integer_compare_right & 0xFFFFFFFF
        return (integer_compare_left > integer_compare_right) - (integer_compare_left < integer_compare_right)
    if method in {"divideUnsigned", "remainderUnsigned"}:
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Integer"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 2 or not all(
                _shift_left_is_int(arg) for arg in actual_args):
            return _REFUSE
        unsigned_division_values = [_fold(arg, resolve_name, depth + 1, array_resolver,
                        config_resolver, conduit_resolver, ext)
                  for arg in actual_args]
        if any(type(value) is not int or not _INT_MIN <= value <= _INT_MAX
               for value in unsigned_division_values):
            return _REFUSE
        dividend, divisor = (value & 0xFFFFFFFF for value in unsigned_division_values)
        if divisor == 0:
            return _REFUSE
        result = (dividend // divisor if method == "divideUnsigned"
                  else dividend % divisor)
        return result if result <= _INT_MAX else result - 0x100000000
    if method in {"parseInt", "parseUnsignedInt"}:
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Integer"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) not in (1, 2):
            return _REFUSE
        radix = 10
        if len(actual_args) == 2:
            radix_node = actual_args[1]
            # This subset proves only a source int literal radix, not a
            # boxed/named/long/cast expression whose scalar value happens to fit.
            if (radix_node.type not in {"decimal_integer_literal", "hex_integer_literal",
                                        "octal_integer_literal", "binary_integer_literal"}
                    or not _shift_left_is_int(radix_node)):
                return _REFUSE
            radix = _fold(radix_node, resolve_name, depth + 1, array_resolver,
                          config_resolver, conduit_resolver, ext)
            if type(radix) is not int or not 2 <= radix <= 36:
                return _REFUSE
        text = _fold(actual_args[0], resolve_name, depth + 1, array_resolver,
                     config_resolver, conduit_resolver, ext)
        if type(text) is not str or not text or len(text) > 4096 or not text.isascii():
            return _REFUSE
        negative = text[0] == "-"
        start = 1 if text[0] in {"+", "-"} else 0
        if start == len(text) or (negative and method == "parseUnsignedInt"):
            return _REFUSE
        limit = (0xFFFFFFFF if method == "parseUnsignedInt" else
                 0x80000000 if negative else _INT_MAX)
        value = 0
        for character in text[start:]:
            code = ord(character)
            if 48 <= code <= 57:
                digit = code - 48
            elif 65 <= code <= 90:
                digit = code - 65 + 10
            elif 97 <= code <= 122:
                digit = code - 97 + 10
            else:
                return _REFUSE
            if digit >= radix:
                return _REFUSE
            value = value * radix + digit
            if value > limit:
                return _REFUSE
        if method == "parseUnsignedInt":
            return value if value <= _INT_MAX else value - 0x100000000
        return -value if negative else value
    if method in {"compress", "expand"}:
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Integer"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 2 or not all(_shift_left_is_int(arg) for arg in actual_args):
            return _REFUSE
        bit_projection_values = [_fold(arg, resolve_name, depth + 1, array_resolver,
                        config_resolver, conduit_resolver, ext) for arg in actual_args]
        if any(type(value) is not int or not _INT_MIN <= value <= _INT_MAX for value in bit_projection_values):
            return _REFUSE
        # All inputs are proven before even a zero mask can produce a value.
        bits, mask = (value & 0xFFFFFFFF for value in bit_projection_values)
        result = packed = 0
        for position in range(32):
            if mask & (1 << position):
                source_bit, target_bit = ((position, packed) if method == "compress"
                                          else (packed, position))
                if bits & (1 << source_bit):
                    result |= 1 << target_bit
                packed += 1
        return result if result <= _INT_MAX else result - 0x100000000
    if method in {"reverse", "reverseBytes", "rotateLeft", "rotateRight"}:
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Integer"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        arity = 2 if method in {"rotateLeft", "rotateRight"} else 1
        if len(actual_args) != arity or not all(
                _shift_left_is_int(arg) for arg in actual_args):
            return _REFUSE
        bit_transform_values = [_fold(arg, resolve_name, depth + 1, array_resolver,
                        config_resolver, conduit_resolver, ext)
                  for arg in actual_args]
        if any(type(value) is not int or not _INT_MIN <= value <= _INT_MAX
               for value in bit_transform_values):
            return _REFUSE
        bits = bit_transform_values[0] & 0xFFFFFFFF
        if method == "reverse":
            result = 0
            for _ in range(32):
                result = (result << 1) | (bits & 1)
                bits >>= 1
        elif method == "reverseBytes":
            result = ((bits & 0xFF) << 24) | ((bits & 0xFF00) << 8) | (
                (bits >> 8) & 0xFF00) | ((bits >> 24) & 0xFF)
        else:
            distance = bit_transform_values[1] & 31
            if method == "rotateLeft":
                result = ((bits << distance) | (bits >> (32 - distance))) & 0xFFFFFFFF
            else:
                result = ((bits >> distance) | (bits << (32 - distance))) & 0xFFFFFFFF
        return result if result <= _INT_MAX else result - 0x100000000
    if method in {"highestOneBit", "lowestOneBit"}:
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Integer"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 1 or not _shift_left_is_int(actual_args[0]):
            return _REFUSE
        value = _fold(actual_args[0], resolve_name, depth + 1, array_resolver,
                      config_resolver, conduit_resolver, ext)
        if type(value) is not int or not _INT_MIN <= value <= _INT_MAX:
            return _REFUSE
        bits = value & 0xFFFFFFFF
        if bits == 0:
            return 0
        selected = ((1 << (bits.bit_length() - 1)) if method == "highestOneBit"
                    else bits & -bits)
        return selected if selected <= _INT_MAX else selected - 0x100000000
    if method in {"bitCount", "numberOfLeadingZeros", "numberOfTrailingZeros"}:
        # Closed int overload only: scalar ints do not prove Java source width.
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Integer"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 1 or not _shift_left_is_int(actual_args[0]):
            return _REFUSE
        value = _fold(actual_args[0], resolve_name, depth + 1, array_resolver,
                      config_resolver, conduit_resolver, ext)
        if type(value) is not int or not _INT_MIN <= value <= _INT_MAX:
            return _REFUSE
        # All three JDK queries inspect the fixed-width two's-complement bits.
        # Python's negative bit_count/bit_length instead inspect magnitude.
        bits = value & 0xFFFFFFFF
        if method == "bitCount":
            return bits.bit_count()
        if bits == 0:
            return 32
        if method == "numberOfLeadingZeros":
            return 32 - bits.bit_length()
        return (bits & -bits).bit_length() - 1
    if method in {"min", "max"}:
        # New closed Math(int,int) capability only. Scalar values alone cannot
        # distinguish long/char/boxed overloads or a value receiver named Math.
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Math"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 2 or not all(_shift_left_is_int(arg) for arg in actual_args):
            return _REFUSE
        math_extrema_values = [_fold(arg, resolve_name, depth + 1, array_resolver,
                        config_resolver, conduit_resolver, ext) for arg in actual_args]
        if any(type(value) is not int or not _INT_MIN <= value <= _INT_MAX for value in math_extrema_values):
            return _REFUSE
        return min(math_extrema_values) if method == "min" else max(math_extrema_values)
    if method == "abs":
        # Java int abs keeps MIN_VALUE on its sole overflow case; Python's
        # unbounded abs would incorrectly produce positive 2147483648.
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Math"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 1 or not _shift_left_is_int(actual_args[0]):
            return _REFUSE
        value = _fold(actual_args[0], resolve_name, depth + 1, array_resolver,
                      config_resolver, conduit_resolver, ext)
        if type(value) is not int or not _INT_MIN <= value <= _INT_MAX:
            return _REFUSE
        return value if value == _INT_MIN else abs(value)
    if method in {"floorDiv", "floorMod"}:
        # Math's signed-floor family is not Java's truncated / and %.
        # Preserve the same closed indexed target and source-width proof;
        # canonical scalar values alone do not authenticate an int overload.
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Math"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 2 or not all(_shift_left_is_int(arg) for arg in actual_args):
            return _REFUSE
        floor_math_values = [_fold(arg, resolve_name, depth + 1, array_resolver,
                        config_resolver, conduit_resolver, ext) for arg in actual_args]
        if any(type(value) is not int or not _INT_MIN <= value <= _INT_MAX for value in floor_math_values):
            return _REFUSE
        dividend, divisor = floor_math_values
        if divisor == 0:
            return _REFUSE  # Runtime ArithmeticException is not a value proof.
        if dividend == _INT_MIN and divisor == -1:
            return _INT_MIN if method == "floorDiv" else 0
        return dividend // divisor if method == "floorDiv" else dividend % divisor
    if method == "parseBoolean":
        # A deliberately closed static capability. Only index consumers carry
        # the authentic positional value-binding oracle; raw scalar folders
        # cannot establish that Boolean denotes a class rather than a value.
        if not _indexed_static_receiver_clear(node, obj, args_node, ext, "Boolean"):
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 1:
            return _REFUSE
        value = _fold(actual_args[0], resolve_name, depth + 1, array_resolver,
                      config_resolver, conduit_resolver, ext)
        # No Unicode case tables, null/Object coercion, or abstract truth value.
        if type(value) is not str or len(value) > 4096 or not value.isascii():
            return _REFUSE
        return value.lower() == "true"
    if method == "valueOf" and obj.type == "identifier" \
            and cast(bytes, obj.text).decode() == "String" and len(args) == 1 \
            and not _receiver_is_shadowed(obj, ext) \
            and _is_jvm_string_name(obj, ext):  # type: ignore[union-attr]
        if not _string_valueof_pattern_clear(node):
            return _REFUSE
        v = _fold(args[0], resolve_name, depth + 1, array_resolver,
                  config_resolver, conduit_resolver, ext)
        if v is TAINT_FREE:
            return TAINT_FREE
        if isinstance(v, (str, int, bool)) and v is not None:
            if isinstance(v, bool):
                return "true" if v else "false"
            return str(v)
        return _REFUSE
    if method not in _PURE_STRING_METHODS:
        return _REFUSE
    if method in ("codePointAt", "codePointBefore", "codePointCount", "offsetByCodePoints"):
        if node.has_error or args_node is None or args_node.has_error:
            return _REFUSE
        args = [a for a in args if a.type not in {"line_comment", "block_comment"}]
        if len(args) != (1 if method in ("codePointAt", "codePointBefore") else 2):
            return _REFUSE
    if method in ("isEmpty", "isBlank", "hashCode", "toString", "intern", "translateEscapes"):
        if node.has_error or args_node is None or args_node.has_error or any(
                a.type not in {"line_comment", "block_comment"} for a in args):
            return _REFUSE
        args = []  # Only trivia may remain in this zero-argument call.
    if method in ("replace", "replaceAll", "replaceFirst", "matches", "repeat"):
        if node.has_error or args_node is None or args_node.has_error:
            return _REFUSE
        args = [a for a in args if a.type not in {"line_comment", "block_comment"}]
        if len(args) != (2 if method in ("replace", "replaceAll", "replaceFirst") else 1):
            return _REFUSE
    if method in ("equalsIgnoreCase", "equals", "startsWith", "endsWith", "compareTo", "indexOf", "lastIndexOf"):
        if node.has_error or args_node is None or args_node.has_error:
            return _REFUSE
        args = [a for a in args if a.type not in {"line_comment", "block_comment"}]
        arities = (1, 2) if method in ("startsWith", "indexOf", "lastIndexOf") else (1,)
        if len(args) not in arities:
            return _REFUSE
    if method == "translateEscapes":
        # Reject unadmitted receiver shapes before folding them: declining
        # outer callbacks must not acquire new inner-call observations.
        if (ext is None or ext.receiver_is_value is None
                or node.has_error or node.has_changes
                or not _string_valueof_pattern_clear(node)):
            return _REFUSE
        literal = _paren_unwrap(obj)
        if (literal is None or literal.type != "string_literal" or literal.has_error
                or literal.has_changes):
            return _REFUSE
        literal_text = literal.text
        if literal_text is None or literal_text.startswith(b'"""'):
            return _REFUSE
    if method == "stripIndent":
        if (array_resolver is not None or config_resolver is not None
                or conduit_resolver is not None):
            return _REFUSE
        # Admit only ordinary source-backed literal receivers, never user objects,
        # abstract values or an inner callback projection borrowed from a name.
        if (node.has_error or node.has_changes or args_node is None
                or args_node.has_error or args_node.has_changes
                or any(a.type not in {"line_comment", "block_comment"} for a in args)):
            return _REFUSE
        literal = _paren_unwrap(obj)
        if (literal is None or literal.type != "string_literal" or literal.has_error
                or literal.has_changes):
            return _REFUSE
        literal_text = literal.text
        if literal_text is None or literal_text.startswith(b'"""'):
            return _REFUSE
        args = []
    receiver = _fold(obj, resolve_name, depth + 1, array_resolver,
                     config_resolver, conduit_resolver, ext)
    if method == "stripIndent":
        return _strip_indent_ascii(receiver)
    if method == "translateEscapes":
        if type(receiver) is not str:
            return _REFUSE
        return _translate_ascii_runtime_escapes(receiver)
    if method == "isEmpty" and receiver is TAINT_FREE:
        return _REFUSE
    if method in ("equals", "hashCode", "startsWith", "endsWith", "compareTo", "indexOf", "lastIndexOf") and type(receiver) is not str:
        return _REFUSE
    if method in ("toLowerCase", "toUpperCase") and args:
        # Explicit ROOT is a capability of authentic indexed source only.
        # Do not fold a Locale object to a scalar or infer a default locale.
        if node.has_error or args_node is None or args_node.has_error:
            return _REFUSE
        actual_args = [arg for arg in args
                       if arg.type not in {"line_comment", "block_comment"}]
        if len(actual_args) != 1:
            return _REFUSE
        locale = actual_args[0]
        locale_obj = locale.child_by_field_name("object")
        locale_field = locale.child_by_field_name("field")
        if (locale.type != "field_access" or locale.has_error
                or locale_obj is None or locale_field is None
                or locale_field.type != "identifier" or locale_field.text != b"ROOT"
                or not _indexed_static_receiver_clear(
                    node, locale_obj, args_node, ext, "Locale")
                or type(receiver) is not str or len(receiver) > 4096
                or not receiver.isascii()):
            return _REFUSE
        return (receiver.lower() if method == "toLowerCase"
                else receiver.upper())
    folded_args: list[Any] = []
    for a in args:
        av = _fold(a, resolve_name, depth + 1, array_resolver,
                   config_resolver, conduit_resolver, ext)
        if av is _REFUSE:
            return _REFUSE
        folded_args.append(av)
    # A char/Character is not a String receiver or concat parameter.
    # Keep String.valueOf(char) and String + char on their separate paths.
    if method == "concat" and any(isinstance(a, _JavaChar) for a in folded_args):
        return _REFUSE
    if method in ("indexOf", "lastIndexOf") and type(folded_args[0]) is int:
        # New overload capability, separate from the unchanged String-needle
        # model below. Values rely on the original canonical-int resolver
        # contract; do not infer char/long widening or a dynamic receiver type.
        codepoint = folded_args[0]
        if (type(receiver) is not str or len(receiver) > 4096
                or not _INT_MIN <= codepoint <= _INT_MAX
                or not _string_valueof_pattern_clear(node)):
            return _REFUSE
        units = _utf16_units(receiver)
        if len(units) > 4096:
            return _REFUSE
        offset = (folded_args[1] if len(folded_args) == 2 else
                  0 if method == "indexOf" else len(units) - 1)
        if type(offset) is not int or not _INT_MIN <= offset <= _INT_MAX:
            return _REFUSE
        if not 0 <= codepoint <= 0x10FFFF:
            return -1  # Java has no matching UTF-16 representation.
        # BMP values (including lone surrogate units) match one code unit;
        # supplementary values match their ordered high/low surrogate pair.
        target = _utf16_units(chr(codepoint))
        if method == "indexOf":
            start = min(max(offset, 0), len(units))
            return units.find(target, start)
        if offset < 0:
            return -1
        start = min(offset, len(units) - 1)
        return units.rfind(target, 0, start + len(target))
    if method in ("startsWith", "indexOf", "lastIndexOf") and len(folded_args) == 2:
        argument, offset = folded_args
        if (type(receiver) is not str or type(argument) is not str
                or type(offset) is not int or not _INT_MIN <= offset <= _INT_MAX
                or len(receiver) > 4096 or len(argument) > 4096):
            return _REFUSE
        units = _utf16_units(receiver)
        argument_units = _utf16_units(argument)
        if len(units) > 4096 or len(argument_units) > 4096:
            return _REFUSE
        if method == "startsWith":
            return (0 <= offset <= len(units) - len(argument_units)
                    and units.startswith(argument_units, offset))
        if method == "indexOf":
            # Java clamps fromIndex to zero/length, including empty needles;
            # Python's negative-relative indexing must not leak into this API.
            start = min(max(offset, 0), len(units))
            return units.find(argument_units, start)
        if offset < 0:
            return -1
        start = min(offset, len(units) - len(argument_units))
        if start < 0:
            return -1
        # Include every match whose START is at most fromIndex. For an empty
        # needle this bound is exactly the clamped Java insertion position.
        return units.rfind(argument_units, 0, start + len(argument_units))
    if method in ("toString", "intern"):
        # Only known String content is preserved. No Object formatting,
        # abstract-value propagation, pool mutation or reference proof.
        if type(receiver) is not str or len(receiver) > 4096:
            return _REFUSE
        if sum(2 if ord(char) > 0xFFFF else 1 for char in receiver) > 4096:
            return _REFUSE
        return receiver
    if method in ("codePointAt", "codePointBefore", "codePointCount", "offsetByCodePoints"):
        # Code-point traversal is concrete-only. Never turn abstract scalar
        # arguments into a clean result via generic TAINT_FREE propagation.
        if (type(receiver) is not str or len(receiver) > 4096
                or any(type(value) is not int or not _INT_MIN <= value <= _INT_MAX
                       for value in folded_args)):
            return _REFUSE
        units = _utf16_units(receiver)
        size = len(units)
        if size > 4096:
            return _REFUSE
        if method == "codePointAt":
            index = folded_args[0]
            if not 0 <= index < size:
                return _REFUSE
            high = ord(units[index])
            if 0xD800 <= high <= 0xDBFF and index + 1 < size:
                low = ord(units[index + 1])
                if 0xDC00 <= low <= 0xDFFF:
                    return 0x10000 + ((high - 0xD800) << 10) + low - 0xDC00
            return high
        if method == "codePointBefore":
            index = folded_args[0]
            if not 0 < index <= size:
                return _REFUSE
            low = ord(units[index - 1])
            if 0xDC00 <= low <= 0xDFFF and index > 1:
                high = ord(units[index - 2])
                if 0xD800 <= high <= 0xDBFF:
                    return 0x10000 + ((high - 0xD800) << 10) + low - 0xDC00
            return low
        if method == "codePointCount":
            index, end = folded_args
            if not 0 <= index <= end <= size:
                return _REFUSE
            count = 0
            while index < end:
                high = ord(units[index])
                index += 1
                if (0xD800 <= high <= 0xDBFF and index < end
                        and 0xDC00 <= ord(units[index]) <= 0xDFFF):
                    index += 1
                count += 1
            return count
        index, offset = folded_args
        # Even offset zero requires a valid starting index. Every step
        # consumes at least one unit, so reject impossible huge offsets
        # before either bounded traversal loop (at most 4096 iterations).
        if not 0 <= index <= size or abs(offset) > size:
            return _REFUSE
        while offset > 0:
            if index >= size:
                return _REFUSE
            high = ord(units[index])
            index += 1
            if (0xD800 <= high <= 0xDBFF and index < size
                    and 0xDC00 <= ord(units[index]) <= 0xDFFF):
                index += 1
            offset -= 1
        while offset < 0:
            if index <= 0:
                return _REFUSE
            low = ord(units[index - 1])
            index -= 1
            if (0xDC00 <= low <= 0xDFFF and index > 0
                    and 0xD800 <= ord(units[index - 1]) <= 0xDBFF):
                index -= 1
            offset += 1
        return index
    if method in ("replaceAll", "replaceFirst", "matches"):
        # One closed regular language only: maximal ASCII digit runs. No
        # regex engine, capture/group syntax, replacement expansion or TF
        # conclusion is inferred from this constant-value capability.
        if (ext is None or ext.receiver_is_value is None
                or not _string_valueof_pattern_clear(node)):
            return _REFUSE
        regex_values = [receiver, *folded_args]
        if any(type(value) is not str or len(value) > 4096
               or not value.isascii() for value in regex_values):
            return _REFUSE
        pattern = folded_args[0]
        if pattern != "[0-9]+":
            return _REFUSE
        if method == "matches":
            # Whole input, never a search; + requires at least one unit.
            return bool(receiver) and all("0" <= char <= "9" for char in receiver)
        replacement = folded_args[1]
        if "$" in replacement or "\\" in replacement:
            return _REFUSE
        regex_pieces: list[str] = []
        size = 0
        position = 0
        replaced = False
        while position < len(receiver):
            if ("0" <= receiver[position] <= "9"
                    and (method == "replaceAll" or not replaced)):
                position += 1
                while position < len(receiver) and "0" <= receiver[position] <= "9":
                    position += 1
                piece = replacement
                replaced = True
            else:
                piece = receiver[position]
                position += 1
            size += len(piece)
            if size > 4096:
                return _REFUSE
            regex_pieces.append(piece)
        return "".join(regex_pieces)
    if method == "repeat":
        # Concrete String/int only; refuse abstract values before generic
        # TAINT_FREE propagation. A negative count throws, even on "".
        count = folded_args[0]
        if (type(receiver) is not str or len(receiver) > 4096
                or type(count) is not int or not 0 <= count <= _INT_MAX):
            return _REFUSE
        units = _utf16_units(receiver)
        # Check the whole output before multiplication can allocate it.
        if len(units) > 4096 or len(units) * count > 4096:
            return _REFUSE
        return _string_from_utf16_units(units * count)
    if method == "replace":
        # Only the concrete String/CharSequence literal overload is modelled.
        # Refuse abstract values before generic TAINT_FREE propagation.
        replace_values = [receiver, *folded_args]
        if any(type(value) is not str or len(value) > 4096 for value in replace_values):
            return _REFUSE
        units, target, replacement = [_utf16_units(value) for value in replace_values]
        if any(len(value) > 4096 for value in (units, target, replacement)):
            return _REFUSE
        # Java inserts an empty target between UTF-16 units. Nonempty
        # targets match without overlap. Bound output before allocating it.
        matches = units.count(target) if target else len(units) + 1
        size = len(units) + matches * (len(replacement) - len(target))
        if size > 4096:
            return _REFUSE
        return _string_from_utf16_units(units.replace(target, replacement))
    if method == "isBlank":
        # Only the closed ASCII Character.isWhitespace domain is modelled.
        # Unlike trim(), blankness does NOT classify NUL/ESC as whitespace.
        # Refuse unknown/char/abstract/non-ASCII before generic TF propagation.
        if type(receiver) is not str or len(receiver) > 4096 or not receiver.isascii():
            return _REFUSE
        return all(character in "\t\n\v\f\r\x1c\x1d\x1e\x1f "
                   for character in receiver)
    if method == "equalsIgnoreCase":
        argument = folded_args[0]
        # Closed ASCII String domain only: Java's Unicode case mappings are
        # outside this model. Reject abstract/char/null values before the
        # generic TAINT_FREE propagation; never lowercase unknown inputs.
        if type(receiver) is not str or type(argument) is not str \
                or len(receiver) > 4096 or len(argument) > 4096 \
                or not receiver.isascii() or not argument.isascii():
            return _REFUSE
        return receiver.lower() == argument.lower()
    if receiver is TAINT_FREE:
        # Value-erasing ops on an attacker-free receiver: the result
        # carries no caller taint whatever the runtime value. charAt/
        # length yield derived scalars — equally attacker-free. A
        # concrete string ARGUMENT to concat is a member of the
        # result and must clear the danger predicate (b40).
        if method == "concat" \
                and not _tf_string_members_clear(ext, folded_args):
            return _REFUSE
        if any(a is TAINT_FREE for a in folded_args):
            return TAINT_FREE if method == "concat" else _REFUSE
        return TAINT_FREE
    if not isinstance(receiver, str) or isinstance(receiver, _JavaChar):
        return _REFUSE
    if any(a is TAINT_FREE for a in folded_args):
        # Concrete RECEIVER (and any concrete args) are members of
        # the concat result — same b40 bar.
        if method == "concat" and not _tf_string_members_clear(
                ext, [receiver, *folded_args]):
            return _REFUSE
        return TAINT_FREE if method == "concat" else _REFUSE
    if method == "isEmpty":
        return not receiver
    if method == "equals":
        argument = folded_args[0]
        if type(argument) is not str:
            return _REFUSE
        # Java String value equality compares UTF-16 code units, not
        # Python's possibly different scalar/surrogate representation.
        return _utf16_units(receiver) == _utf16_units(argument)
    if method in ("indexOf", "lastIndexOf"):
        argument = folded_args[0]
        if type(argument) is not str or len(receiver) > 4096 or len(argument) > 4096:
            return _REFUSE
        # Java search offsets count UTF-16 units, including matches of a
        # single surrogate half. Bound full operands, never search prefixes.
        units = _utf16_units(receiver)
        argument_units = _utf16_units(argument)
        if len(units) > 4096 or len(argument_units) > 4096:
            return _REFUSE
        return (units.find(argument_units) if method == "indexOf"
                else units.rfind(argument_units))
    if method == "compareTo":
        argument = folded_args[0]
        if type(argument) is not str or len(receiver) > 4096 or len(argument) > 4096:
            return _REFUSE
        # Java lexical ordering and its exact difference use unsigned
        # UTF-16 units, not Python scalar ordering. Never compare prefixes
        # truncated to a work budget.
        units = _utf16_units(receiver)
        argument_units = _utf16_units(argument)
        if len(units) > 4096 or len(argument_units) > 4096:
            return _REFUSE
        for left, right in zip(units, argument_units):
            if left != right:
                return ord(left) - ord(right)
        return len(units) - len(argument_units)
    if method in ("startsWith", "endsWith"):
        argument = folded_args[0]
        if type(argument) is not str or len(receiver) > 4096 or len(argument) > 4096:
            return _REFUSE
        # Java prefix/suffix predicates compare UTF-16 units, including
        # lone surrogates. Bound this model and never compare truncations.
        units = _utf16_units(receiver)
        argument_units = _utf16_units(argument)
        if len(units) > 4096 or len(argument_units) > 4096:
            return _REFUSE
        return (units.startswith(argument_units) if method == "startsWith"
                else units.endswith(argument_units))
    if method == "hashCode":
        # Bound only this new model; never return a truncated hash.
        if len(receiver) > 4096:
            return _REFUSE
        units = _utf16_units(receiver)
        if len(units) > 4096:
            return _REFUSE
        # Java String hashes UTF-16 code units with signed int arithmetic.
        value = 0
        for unit in units:
            value = (31 * value + ord(unit)) & 0xFFFFFFFF
        return value if value <= _INT_MAX else value - 0x100000000
    if method == "length":
        if folded_args:
            return _REFUSE
        return len(_utf16_units(receiver))
    if method == "trim":
        # Java trim strips only <= U+0020, even in a Unicode String.
        # A folded char is not a String receiver for these methods.
        if folded_args or type(receiver) is not str:
            return _REFUSE
        return receiver.strip("".join(chr(code) for code in range(0x21)))
    if method in ("toLowerCase", "toUpperCase"):
        # Zero-arg conversion uses the target's unknown default locale.
        # Turkish/Azeri mappings affect ASCII I/i as well as non-ASCII.
        if folded_args or not receiver.isascii():
            return _REFUSE
        sensitive = "I" if method == "toLowerCase" else "i"
        if sensitive in receiver:
            return _REFUSE
        return (receiver.lower() if method == "toLowerCase"
                else receiver.upper())
    if method == "concat":
        if len(folded_args) != 1 or not isinstance(folded_args[0], str):
            return _REFUSE
        return _string_from_utf16_units(_utf16_units(receiver + folded_args[0]))
    if method == "substring":
        if len(folded_args) not in (1, 2):
            return _REFUSE
        if not all(_is_int(a) for a in folded_args):
            return _REFUSE
        units = _utf16_units(receiver)
        lo = folded_args[0]
        hi = folded_args[1] if len(folded_args) == 2 else len(units)
        if not (0 <= lo <= hi <= len(units)):
            return _REFUSE
        return _string_from_utf16_units(units[lo:hi])
    if method == "charAt":
        if len(folded_args) != 1:
            return _REFUSE
        idx = folded_args[0]
        if isinstance(idx, bool) or not isinstance(idx, int):
            return _REFUSE
        units = _utf16_units(receiver)
        if not (0 <= idx < len(units)):
            return _REFUSE
        return _JavaChar(units[idx])
    return _REFUSE


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _utf16_units(s: str) -> str:
    """Expand astral points to Java code units; retain existing surrogates."""
    units: list[str] = []
    for char in s:
        value = ord(char)
        if value <= 0xFFFF:
            units.append(char)
        else:
            value -= 0x10000
            units.extend((chr(0xD800 + (value >> 10)),
                          chr(0xDC00 + (value & 0x3FF))))
    return "".join(units)


def _string_from_utf16_units(units: str) -> str:
    """Represent complete pairs as astral points without changing any units."""
    chars: list[str] = []
    index = 0
    while index < len(units):
        high = ord(units[index])
        if 0xD800 <= high <= 0xDBFF and index + 1 < len(units):
            low = ord(units[index + 1])
            if 0xDC00 <= low <= 0xDFFF:
                chars.append(chr(0x10000 + ((high - 0xD800) << 10) + low - 0xDC00))
                index += 2
                continue
        chars.append(units[index])
        index += 1
    return "".join(chars)


def _utf16_faithful(s: str) -> bool:
    """True when Python code points already equal Java code units.

    Mixed char/int comparisons still need one code unit per folded char.
    String indexing separately expands astral points before operating.
    """
    return all(ord(c) <= 0xFFFF for c in s)


def _paren_unwrap(n: Node | None) -> Node | None:
    while n is not None and n.type == "parenthesized_expression":
        inner = [c for c in n.children if c.is_named]
        if len(inner) != 1:
            return n
        n = inner[0]
    return n


_SHIFT_TYPE_NODE_CAP = 128


def _shift_left_is_int(node: Node | None) -> bool:
    """Prove int width using capped syntax, never an untyped scalar value.

    This is not a type binder. Shift result width follows its left
    operand; other numeric operators require int proof on both sides.
    """
    pending = [(node, 0)]
    visited = 0
    while pending:
        current, depth = pending.pop()
        visited += 1
        if (visited > _SHIFT_TYPE_NODE_CAP or current is None
                or current.has_error or depth > _MAX_DEPTH):
            return False
        kind = current.type
        if kind in ("decimal_integer_literal", "hex_integer_literal",
                    "octal_integer_literal", "binary_integer_literal"):
            raw = current.text
            if not isinstance(raw, bytes) or raw.endswith((b"l", b"L")):
                return False
            continue
        if kind == "parenthesized_expression":
            children = [child for child in current.children if child.is_named]
            if len(children) != 1:
                return False
            pending.append((children[0], depth + 1))
            continue
        operator = current.child_by_field_name("operator")
        op = operator.type if operator is not None else ""
        if kind == "unary_expression" and op in ("+", "-", "~"):
            pending.append((current.child_by_field_name("operand"), depth + 1))
            continue
        if kind == "binary_expression":
            if op in ("<<", ">>", ">>>"):
                pending.append((current.child_by_field_name("left"), depth + 1))
                continue
            if op in ("+", "-", "*", "/", "%", "&", "|", "^"):
                pending.append((current.child_by_field_name("left"), depth + 1))
                pending.append((current.child_by_field_name("right"), depth + 1))
                continue
        return False
    return True

# Expression shapes whose Java runtime type is a PRIMITIVE int (never
# a boxed Integer): integer literals, arithmetic (binary/unary
# numeric operators unbox their operands and yield primitives).
_PRIMITIVE_INT_NODES = frozenset({
    "decimal_integer_literal", "hex_integer_literal",
    "octal_integer_literal", "binary_integer_literal",
    "binary_expression", "unary_expression",
})


def _eq_semantics_are_value(left_node: Node | None, right_node: Node | None,
                            left: Any, right: Any) -> bool:
    """True when Java runtime ``==`` / ``!=`` on these operands is a
    VALUE comparison, so folding by Python value is faithful.

    Java ``==`` compares references for object operands. The folder's
    values erase that distinction: ``_fold_pure_call`` yields Python
    strs for ``substring``/``concat``/``toLowerCase``/… whose runtime
    results are NEW (non-interned) String objects, so a by-value fold
    of ``t == "a"`` returns True where the runtime is reference-false
    — and a wrong truth value in branch-selection position prunes the
    LIVE branch (the false-suppression direction the module docstring
    forbids). Boxed ``Integer == Integer`` beyond the -128..127 cache
    has the same hazard, and declared types are unknown here.

    Value semantics are guaranteed only when at least one operand is
    syntactically a PRIMITIVE-producing expression (the other side
    then unboxes, JLS 15.21):

    * explicit reference-vs-null tests, or two known null references;
      a null-valued identifier is NOT evidence that a primitive comparison
      can avoid unboxing (which may throw instead of yielding a boolean);
    * both booleans — folded booleans come from literals / logical
      expressions (primitives), and autoboxing yields the canonical
      cached ``Boolean`` objects, so even boxed-vs-boxed reference
      comparison agrees with value comparison;
    * a ``character_literal`` operand — the comparison is primitive
      ``char`` (a String operand would not compile against a char);
    * for int values, an integer-literal / arithmetic / unary operand.

    Everything else refuses — notably ALL String comparisons without
    a char-literal side (even literal-vs-literal: the interning
    argument would be sound there, but carving it back in would make
    the boundary depend on where every identifier's value came from;
    the trade-off runs in the refusal direction and ``.equals`` is
    the idiomatic spelling for value comparison anyway) and
    identifier-vs-identifier ints (both sides could be boxed).
    """
    ln = _paren_unwrap(left_node)
    rn = _paren_unwrap(right_node)
    if left is None or right is None:
        if left is None and right is None:
            return True
        explicit_left = ln is not None and ln.type == "null_literal"
        explicit_right = rn is not None and rn.type == "null_literal"
        if explicit_left or explicit_right:
            other_node, other = (rn, right) if explicit_left else (ln, left)
            # A literal null establishes reference comparison only on valid
            # reference operands. Direct primitive syntax is not such proof.
            if isinstance(other, _JavaChar) or (
                    type(other) in (int, bool) and other_node is not None
                    and (other_node.type in _PRIMITIVE_INT_NODES
                         or other_node.type in {"true", "false"})):
                return False
            return True
        # A plain folded String is a reference. Other scalar values erase
        # boxed-vs-primitive identity: do not turn null unboxing into False.
        other = right if left is None else left
        return type(other) is str
    if isinstance(left, bool) and isinstance(right, bool):
        return True
    if isinstance(left, str) or isinstance(right, str):
        return (ln is not None and ln.type == "character_literal") or \
            (rn is not None and rn.type == "character_literal")
    if _is_int(left) and _is_int(right):
        return (ln is not None and ln.type in _PRIMITIVE_INT_NODES) or \
            (rn is not None and rn.type in _PRIMITIVE_INT_NODES)
    return False


def _fold_binop(op: str, left: Any, right: Any) -> Any:
    if op == "+" and isinstance(left, str) and isinstance(right, str):
        if isinstance(left, _JavaChar) and isinstance(right, _JavaChar):
            return _REFUSE  # Numeric promotion, outside the modelled subset.
        # Preserve the Java units while canonicalizing a pair newly completed
        # across the join. Lone/reversed surrogate units remain unchanged.
        return _string_from_utf16_units(_utf16_units(left + right))
    if _is_int(left) and _is_int(right):
        if op in ("&", "|", "^"):
            # Exact signed-32 operands give the same two's-complement
            # bitwise value in Java and Python; do not infer wider ints.
            if not (_INT_MIN <= left <= _INT_MAX
                    and _INT_MIN <= right <= _INT_MAX):
                return _REFUSE
            return {"&": left & right, "|": left | right, "^": left ^ right}[op]
        if op in ("+", "-", "*"):
            v = {"+": left + right, "-": left - right, "*": left * right}[op]
            return v if _INT_MIN <= v <= _INT_MAX else _REFUSE
        if op in ("/", "%"):
            if right == 0:
                return _REFUSE
            # Java integer division truncates toward zero.
            q = abs(left) // abs(right)
            if (left < 0) != (right < 0):
                q = -q
            if op == "/":
                return q if _INT_MIN <= q <= _INT_MAX else _REFUSE
            return left - q * right
        if op in ("<", "<=", ">", ">="):
            return {"<": left < right, "<=": left <= right,
                    ">": left > right, ">=": left >= right}[op]
    if op in ("==", "!="):
        # The caller already proved primitive equality semantics. Mixed
        # char/int equality compares numeric values after Java promotion;
        # this does not add character arithmetic or String comparisons.
        if isinstance(left, _JavaChar) and _is_int(right):
            if len(left) != 1 or not _utf16_faithful(left):
                return _REFUSE
            left = ord(left)
        elif isinstance(right, _JavaChar) and _is_int(left):
            if len(right) != 1 or not _utf16_faithful(right):
                return _REFUSE
            right = ord(right)
        # By-value equality is faithful only where Java's runtime
        # ``==`` is a value comparison — the caller (_fold) gates on
        # _eq_semantics_are_value before reaching here (reference
        # comparison of pure-call Strings / boxed Integers must
        # refuse, never fold).
        if type(left) is type(right) or (left is None or right is None):
            return (left == right) if op == "==" else (left != right)
        return _REFUSE
    if op in ("&&", "||") and isinstance(left, bool) and isinstance(right, bool):
        return (left and right) if op == "&&" else (left or right)
    return _REFUSE


def _index_ext(index: JavaConstIndex, allow_taint_free: bool):
    """Carry exact-creation and positional value-binding evidence from the index.

    Receiver scope remains active for value-only consumers too: a local named
    String must not borrow the static String.valueOf special case.
    """
    return _FoldExt(allow_taint_free=allow_taint_free,
                    xfile=index.xfile,
                    receiver_type=index.receiver_type_at,
                    receiver_is_value=index._is_value_receiver)


def _make_point_resolver(rd, index: JavaConstIndex, array_resolver=None,
                         config_resolver=None, conduit_resolver=None,
                         ext=None):
    """Name resolver over the reaching-defs oracle: every reaching
    definition of the name at the program point must itself fold, and
    all must fold to the same value (see module docstring; TAINT_FREE
    values agree only with TAINT_FREE — an unknown attacker-free value
    never equals a known constant). Shared by the constant-definers
    gate and the switch-discriminant refinement.
    """

    def resolve_at(node, name: str, depth: int,
                   visiting: set[tuple[int, str]]) -> Any:
        if depth > _MAX_DEPTH:
            return _REFUSE
        try:
            defs = rd.at(node, name)
        except Exception:  # noqa: BLE001
            return _REFUSE
        if not defs:
            return _REFUSE
        values: list[Any] = []
        for d in defs:
            lineno = getattr(d, "lineno", 0)
            key = (lineno, name)
            if key in visiting:
                return _REFUSE
            rhs = index.rhs_at(lineno, name)
            if rhs is None:
                return _REFUSE
            visiting.add(key)
            val = _fold(
                rhs,
                lambda nm, dp, _d=d: resolve_at(_d, nm, dp, visiting),
                depth,
                array_resolver,
                config_resolver,
                conduit_resolver,
                ext,
            )
            visiting.discard(key)
            if val is _REFUSE:
                return _REFUSE
            # Neither widening a char RHS nor narrowing an integer RHS
            # to char is modelled. A declaration must establish identity.
            declarator = rhs.parent
            declaration = (declarator.parent if declarator is not None
                           and declarator.type == "variable_declarator" else None)
            target_type = (declaration.child_by_field_name("type")
                           if declaration is not None else None)
            if not _constant_conversion_is_identity(
                    val, target_type.text if target_type is not None else None):
                return _REFUSE
            values.append(val)
        first = values[0]
        for v in values[1:]:
            if v is TAINT_FREE or first is TAINT_FREE:
                if v is not first:
                    return _tf_union(ext, values)
                continue
            if v is not first and v != first:
                return _tf_union(ext, values)
            if type(v) is not type(first):
                return _tf_union(ext, values)
        return first

    return resolve_at


def _tf_union(ext, values) -> Any:
    """Merge verdict for non-agreeing definers that each folded.

    Everything ``_fold`` produces is compile-time-known or proven
    attacker-free by construction, so a disagreement between folded
    values is still a union of attacker-free values — taint-free,
    never a usable value.  Value consumers (tier off) keep the
    historical refusal byte-for-byte; the union exists only for the
    suppression question (b42).

    Concrete STRING members additionally clear the caller's danger
    predicate (``ext.union_member_check``) or the merge refuses — the
    b40 composition: a value-based finding class is violated by the
    constant itself, however attacker-free, and the finite-value-set
    path already refuses such sets per element.  No predicate at this
    entry means no danger authority: refuse, never assume.  Valueless
    TAINT_FREE members ride the b37 tier precedent (no value to
    check); ints and booleans cannot carry a danger charset.
    """
    if ext is None or not ext.allow_taint_free:
        return _REFUSE
    strs = [v for v in values if isinstance(v, str)]
    if strs:
        chk = ext.union_member_check
        if chk is None or not chk(strs):
            return _REFUSE
    ext.union_hits.append(1)
    return TAINT_FREE


def fold_expr_at(rd, at_node, expr_node, index: JavaConstIndex,
                 array_resolver=None,
          config_resolver=None, conduit_resolver=None,
          allow_taint_free: bool = False,
          ban_tf_system_reads: bool = False,
          union_member_check=None) -> Any:
    """Fold an arbitrary expression at a program point: identifiers
    resolve through the reaching-defs oracle at ``at_node`` with the
    same all-defs-must-agree policy as the constant-definers gate.
    Returns the folded value or :data:`REFUSE`; TAINT_FREE only when
    ``allow_taint_free`` (value consumers keep the value-only
    contract)."""
    if not index.ok:
        return _REFUSE
    ext = _index_ext(index, allow_taint_free)
    ext.ban_tf_system_reads = ban_tf_system_reads
    ext.union_member_check = union_member_check
    resolve_at = _make_point_resolver(rd, index, array_resolver,
                                      config_resolver, conduit_resolver,
                                      ext)
    visiting: set[tuple[int, str]] = set()
    val = _fold(
        expr_node,
        lambda nm, dp: resolve_at(at_node, nm, dp, visiting),
        0,
        array_resolver,
        config_resolver,
        conduit_resolver,
        ext,
    )
    return _tf_or_refuse(val, ext if allow_taint_free else None)


def definers_all_fold(
    rd,
    at_node,
    name: str,
    index: JavaConstIndex,
    array_resolver=None,
    config_resolver=None,
    conduit_resolver=None,
    ban_tf_system_reads: bool = False,
    union_member_check=None,
) -> bool:
    """True when EVERY reaching definer of ``name`` at ``at_node``
    folds to a compile-time constant — the values need NOT agree
    (taint-freedom, not value identity; a variable that is provably
    one of several constants carries no caller taint). Nested
    identifier resolution keeps the strict all-defs-must-agree policy
    of :func:`_make_point_resolver`, so relaxation applies only to the
    named variable's own definer set, never inside arithmetic.

    This is the taint-freedom consumer, so the :data:`TAINT_FREE` tier
    is enabled here: a definer that resolves to a provably
    attacker-uncontrolled value (system reads, cross-file static-final
    config, their concats) counts as folding — its exact value is
    irrelevant to the no-caller-taint conclusion this function
    exists to draw. ``ban_tf_system_reads`` withdraws the tier's
    bounded-system-read leg for findings whose own candidate source
    is such a read (the b42 circularity ban — see
    :func:`all_definers_constant`)."""
    if not index.ok:
        return False
    ext = _index_ext(index, allow_taint_free=True)
    ext.ban_tf_system_reads = ban_tf_system_reads
    ext.union_member_check = union_member_check
    resolve_at = _make_point_resolver(rd, index, array_resolver,
                                      config_resolver, conduit_resolver,
                                      ext)
    try:
        defs = rd.at(at_node, name)
    except Exception:  # noqa: BLE001 — oracle failure reads as refuse
        return False
    if not defs:
        return False
    for d in defs:
        rhs = index.rhs_at(getattr(d, "lineno", 0), name)
        if rhs is None:
            return False
        val = _fold(
            rhs,
            lambda nm, dp, _d=d: resolve_at(_d, nm, dp, set()),
            0,
            array_resolver,
            config_resolver,
            conduit_resolver,
            ext,
        )
        if val is _REFUSE:
            return False
    return True


def definer_fold_values(
    rd,
    at_node,
    name: str,
    index: JavaConstIndex,
    array_resolver=None,
    config_resolver=None,
    conduit_resolver=None,
    max_definers: int = 8,
) -> tuple[Any, ...] | None:
    """The folded VALUE of every reaching definer of ``name`` at
    ``at_node``, or None when any definer refuses. Values need not
    agree — this is the finite-value-set consumer (b40): a variable
    provably one of several compile-time constants carries no caller
    taint, and the caller decides whether the SET itself is
    acceptable (danger-model check per element).

    Value-only by construction: the TAINT_FREE tier stays disabled —
    a taint-free-but-unknown value has no member to run through a
    danger model, so it must refuse here (the plain taint-freedom
    conclusion without the set is :func:`definers_all_fold` /
    :func:`all_definers_constant`'s job). Definer sets larger than
    ``max_definers`` refuse (bounded recognizer).
    """
    if not index.ok:
        return None
    ext = _index_ext(index, allow_taint_free=False)
    resolve_at = _make_point_resolver(rd, index, array_resolver,
                                      config_resolver, conduit_resolver,
                                      ext)
    try:
        defs = rd.at(at_node, name)
    except Exception:  # noqa: BLE001 — oracle failure reads as refuse
        return None
    if not defs or len(defs) > max_definers:
        return None
    values = []
    for d in defs:
        rhs = index.rhs_at(getattr(d, "lineno", 0), name)
        if rhs is None:
            return None
        val = _fold(
            rhs,
            lambda nm, dp, _d=d: resolve_at(_d, nm, dp, set()),
            0,
            array_resolver,
            config_resolver,
            conduit_resolver,
            ext,
        )
        if val is _REFUSE or val is TAINT_FREE \
                or not isinstance(val, (str, int)) \
                or isinstance(val, bool):
            return None
        values.append(val)
    return tuple(values)


def all_definers_constant(
    rd,
    sink,
    sink_arg: str,
    index: JavaConstIndex,
    array_resolver=None,
    config_resolver=None,
    conduit_resolver=None,
    ban_tf_system_reads: bool = False,
    union_member_check=None,
) -> str | None:
    """None when the constancy proof fails; a short reason string when
    every reaching definition of ``sink_arg`` at ``sink`` folds to the
    same compile-time constant (the reason names the value's type, not
    the value — audit records shouldn't quote scanned content), or —
    the b37 taint-free tier — when every definer is provably
    attacker-uncontrolled (system reads / cross-file static-final
    config and their concats) though the runtime value is unknown.
    Suppression here is exactly the taint-freedom conclusion, so the
    tier is sound for this consumer; the reason string distinguishes
    the two proofs for the audit record.
    """
    if not index.ok:
        return None

    ext = _index_ext(index, allow_taint_free=True)
    if ext is not None:
        ext.ban_tf_system_reads = ban_tf_system_reads
        ext.union_member_check = union_member_check
    resolve_at = _make_point_resolver(rd, index, array_resolver,
                                      config_resolver, conduit_resolver,
                                      ext)
    value = resolve_at(sink, sink_arg, 0, set())
    if value is _REFUSE:
        return None
    if value is TAINT_FREE:
        if ext.union_hits:
            # b42: the definers disagreed on the value but every one
            # folded — the branch selector is irrelevant to the
            # attacker-control question.
            return (
                "every reaching definer of the sink argument folds to "
                "an attacker-free value (non-agreeing taint-free union)"
            )
        return (
            "every reaching definer of the sink argument is provably "
            "attacker-uncontrolled (taint-free system/config reads)"
        )
    if isinstance(value, str) \
            and not _tf_string_members_clear(ext, (value,)):
        # b40: the agreed-value arm holds itself to the _tf_union bar
        # — the same constant DISAGREEING across definers would refuse
        # via the member check, so agreeing on it must not mint the
        # suppression reason either. A danger-bearing compile-time
        # constant violates a value-based finding class on its own.
        return None
    return (
        f"every reaching definer of the sink argument folds to the "
        f"same compile-time {'char' if isinstance(value, _JavaChar) else type(value).__name__} constant"
    )
