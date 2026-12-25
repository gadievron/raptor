"""Bounded cross-file constant resolution for the Java const-folder.

Two resolutions, both refusal-first, both under the b21 cross-file
discipline (unambiguous declaring file located under the source root,
hard candidate caps, package-qualified match when the import map gives
one):

* ``Cls.FIELD`` where the declaring field is ``static final`` with an
  initializer that folds using ONLY literals, other static-final
  fields of the same class (depth-capped recursion), and the
  taint-free system-read allowlist. Yields a compile-time constant, or
  the :data:`~core.analysis.const_fold_java.TAINT_FREE` sentinel when
  the initializer is provably attacker-uncontrolled but its runtime
  value is unknown (``System.getProperty("user.dir") + "x"``-style).
* ``Cls.m(...)`` / ``new Cls(...).m(...)`` where the declaring class
  has exactly ONE method named ``m`` whose body is a single
  ``return <expr>;`` folding under the same restricted resolver.
  Parameters never resolve, so any body that touches an argument or
  instance state refuses; creation arguments are therefore irrelevant
  to the returned value and tolerated. Instance dispatch is sound only
  when the runtime class is exact — the caller must prove it (direct
  ``new Cls().m()`` or a creation-typed local); a subclass override
  can never be selected because the exact class's own declaration is
  the resolved body.

Finality makes a resolved String field immutable, so no
mutation-anywhere tree scan is needed (unlike the mutable-collection
resolver this mirrors).
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any
from typing import TYPE_CHECKING

from core.source import DEFAULT_MAX_SOURCE_CHARS, read_contained_bytes
from core.source.java_unicode import java_unicode_unverified

if TYPE_CHECKING:
    from tree_sitter import Node

logger = logging.getLogger(__name__)

_MAX_DECLARING_CANDIDATES = 8
_MAX_FIELD_DEPTH = 4
_MAX_CLASS_CACHE = 32
_MAX_SOURCE_BYTES = DEFAULT_MAX_SOURCE_CHARS


def _read_java_source(root: Path, path: Path) -> str | None:
    content = read_contained_bytes(root, path.absolute(), _MAX_SOURCE_BYTES)
    if content is None or content[1]:
        return None
    text = content[0].decode("utf-8", errors="replace")
    if java_unicode_unverified(text, language="java"):
        raise _UnicodeSourceUnverified("Java Unicode translation profile unverified")
    return text


def _parser():
    try:
        from core.inventory.extractors import _ts_language
        import tree_sitter
        lang = _ts_language("java")
        if lang is None:
            return None
        from core.inventory._ts_cache import bounded
        return bounded(tree_sitter.Parser(lang), label="java")
    except Exception:  # noqa: BLE001 — optional dependency
        return None


def _text(n) -> str:
    return n.text.decode("utf-8", "replace") if n is not None else ""


def _package_of(root) -> str:
    for ch in root.children:
        if ch.type == "package_declaration":
            for c in ch.children:
                if c.type in ("scoped_identifier", "identifier"):
                    return _text(c)
    return ""


def _caller_unit_snapshot_complete(root, raw: bytes) -> bool:
    """Authenticate a whole parsed unit including omitted layout margins.

    Tree-sitter's program may start at its first token, after leading layout.
    Only ASCII layout may lie outside its exact source slice; omitted package
    or declaration tokens never become a proved default-package absence.
    """
    start, end = root.start_byte, root.end_byte
    if (root.type != "program" or root.has_error or root.child_count > 256
            or type(start) is not int or type(end) is not int
            or not 0 <= start <= end <= len(raw)
            or root.text != raw[start:end]):
        return False
    return (all(byte in (9, 10, 13, 32) for byte in raw[:start])
            and all(byte in (9, 10, 13, 32) for byte in raw[end:]))


def _chain_text(node) -> str | None:
    """Dotted text of a pure identifier chain; None for anything with
    a non-identifier link (calls, array access, this/super)."""
    parts = []
    cur = node
    while cur is not None:
        if cur.type in ("field_access", "scoped_identifier"):
            fld = (cur.child_by_field_name("field")
                   or cur.child_by_field_name("name"))
            obj = (cur.child_by_field_name("object")
                   or cur.child_by_field_name("scope"))
            if fld is None or fld.type != "identifier":
                return None
            parts.append(_text(fld))
            cur = obj
            continue
        if cur.type == "identifier":
            parts.append(_text(cur))
            return ".".join(reversed(parts))
        return None
    return None


class _Refused(Exception):
    pass


class _UnicodeSourceUnverified(_Refused):
    """The raw source cannot vouch for a translated Java program."""


def _declared_members(root):
    body = root.child_by_field_name("body")
    if body is None:
        return
    for node in body.named_children:
        # Enum constants and nested types do not declare members on the owner.
        if node.type == "enum_body_declarations":
            yield from node.named_children
        else:
            yield node


def _method_parameter_names(decl) -> frozenset[str] | None:
    params = decl.child_by_field_name("parameters")
    if params is None:
        return None
    names = set()
    for param in params.named_children:
        if param.type == "receiver_parameter":
            continue
        if param.type == "formal_parameter":
            name = param.child_by_field_name("name")
        elif param.type == "spread_parameter":
            variable = next((n for n in param.named_children
                             if n.type == "variable_declarator"), None)
            name = variable.child_by_field_name("name") if variable is not None else None
        else:
            return None
        if name is None:
            return None
        names.add(_text(name))
    return frozenset(names)


def _method_accepts_arity(decl, argc: int) -> bool:
    """Require an applicable declared parameter count, without overload binding."""
    params = decl.child_by_field_name("parameters")
    if params is None:
        return False
    fixed = 0
    variadic = False
    for param in params.named_children:
        if param.type == "receiver_parameter" and fixed == 0 and not variadic:
            continue
        if param.type == "formal_parameter" and not variadic:
            fixed += 1
        elif param.type == "spread_parameter" and not variadic:
            variadic = True
        else:
            return False
    return argc >= fixed if variadic else argc == fixed


class XFileConst:
    """Per-finding cross-file resolver; every lookup memoized, every
    failure a refusal (``None``)."""

    def __init__(self, java_file_path: str, repo_root: str | None) -> None:
        self._file = Path(java_file_path)
        self._contexts: dict[Path, XFileConst] = {self._file.resolve(): self}
        # Shared only by this finding's declaring-file contexts, never global.
        self._field_initializers: list[tuple[Path, int, int, int]] = []
        self._root = Path(repo_root) if repo_root else None
        self._parser = _parser()
        self.ok = self._parser is not None and self._root is not None \
            and self._root.is_dir()
        self._imports: dict[str, str] = {}
        self._source_unverified = False
        # Same admitted caller snapshot as the import map, never a new search.
        self._caller_unit: tuple[Any, str, bytes] | None = None
        self._class_cache: dict[str, tuple[Any, Path] | None] = {}
        self._class_refusals: set[str] = set()
        # Positive discovery provenance, bounded by the existing class cache.
        self._secondary_unit_chains: set[str] = set()
        # simple class name -> does ANY <Simple>.java exist under the
        # root (the JDK tier's miss proof; see resolve_field).
        self._simple_name_cache: dict[str, bool] = {}
        self._field_cache: dict[tuple[str, str], Any] = {}
        self._method_cache: dict[tuple[str, str, int], Any] = {}
        # None = not scanned; ("poisoned",) = a variable-key
        # System.setProperty exists somewhere (any key may be written);
        # otherwise the frozenset of literally-written property keys.
        self._setproperty_scan: frozenset[str] | tuple[str] | None = None
        # Admission precedes parsing, import facts and every value tier. An
        # unavailable or Unicode-unverified caller cannot fall back to a JDK
        # prefix merely because its import map would otherwise be empty.
        text = None
        try:
            text = _read_java_source(
                self._root or self._file.absolute().parent, self._file)
            if text is None:
                raise _Refused("current source unavailable")
        except Exception:  # noqa: BLE001 — unknown source supplies no authority
            self._source_unverified = True
            self.ok = False
        # A readable admitted caller without a source root still supports the
        # existing namespace-only JDK tier; no target JVM identity is proved.
        if self._parser is not None and text is not None:
            try:
                tree = self._parser.parse(
                    text.encode("utf-8", errors="replace"))
                from core.analysis.cfg_builder_java import build_import_map
                types, _statics = build_import_map(tree.root_node)
                self._imports = dict(types)
                root = tree.root_node
                raw = text.encode("utf-8", errors="replace")
                if _caller_unit_snapshot_complete(root, raw):
                    self._caller_unit = (root, _package_of(root), raw)
            except Exception:  # noqa: BLE001 — no parsed current-source facts
                self._source_unverified = True
                self.ok = False
                self._imports = {}

    def _context_for_file(self, path: Path) -> XFileConst | None:
        """Reuse bounded source-owned import/package and recursion caches."""
        key = path.resolve()
        context = self._contexts.get(key)
        if context is not None:
            return context
        if len(self._contexts) >= _MAX_CLASS_CACHE:
            return None
        context = XFileConst(str(path), str(self._root) if self._root else None)
        if not context.ok:
            return None
        context._contexts = self._contexts
        context._field_initializers = self._field_initializers
        self._contexts[key] = context
        return context

    # ---- class location -------------------------------------------------

    def _caller_unit_class(self, chain: str, simple: str, package: str):
        """One direct type from the admitted caller snapshot, or no candidate.

        This supplies no lexical binder. Call-site value/member/local type
        shadow guards remain the folder's job; ambiguous import facts refuse.
        """
        if self._caller_unit is None:
            return None
        root, current_package, raw = self._caller_unit
        if not _caller_unit_snapshot_complete(root, raw):
            raise _Refused("caller unit snapshot unavailable")
        classes = [node for node in root.named_children
                   if node.type in ("class_declaration", "enum_declaration",
                                    "record_declaration", "interface_declaration")
                   and node.child_by_field_name("name") is not None
                   and _text(node.child_by_field_name("name")) == simple]
        if not classes:
            return None
        if len(classes) != 1:
            raise _Refused("caller unit declaring class ambiguous")
        if package and package != current_package:
            if chain == simple and chain in self._imports:
                raise _Refused("caller unit type conflicts with import")
            return None
        # A static import may supply a value with this spelling. Do not
        # classify it as a type merely because this file also declares one.
        for declaration in root.children:
            if declaration.type != "import_declaration":
                continue
            children = declaration.children
            if len(children) > 64:
                raise _Refused("caller unit import incomplete")
            is_static = any(child.type == "static" for child in children)
            if not is_static:
                scoped = [child for child in children if child.type == "scoped_identifier"]
                name = scoped[0].child_by_field_name("name") if len(scoped) == 1 else None
                expected = current_package + "." + simple if current_package else simple
                if (name is not None and _text(name) == simple
                        and _text(scoped[0]) != expected):
                    raise _Refused("caller unit type import ambiguous")
                continue
            if any(child.type == "asterisk" for child in children):
                raise _Refused("caller unit static import unknown")
            scoped = [child for child in children if child.type == "scoped_identifier"]
            name = scoped[0].child_by_field_name("name") if len(scoped) == 1 else None
            if name is None or _text(name) == simple:
                raise _Refused("caller unit static value import ambiguous")
        return classes[0]

    def _locate_class(self, chain: str):
        """Locate the single declaring file for ``chain`` (simple name
        or dotted FQN). Returns (declaring_class, path) or None."""
        if chain in self._class_cache:
            return self._class_cache[chain]
        if len(self._class_cache) >= _MAX_CLASS_CACHE:
            return None
        result = None
        try:
            fqn = self._imports.get(chain, chain)
            simple = fqn.rsplit(".", 1)[-1]
            package = fqn.rsplit(".", 1)[0] if "." in fqn else ""
            candidates = []
            unit_class = self._caller_unit_class(chain, simple, package)
            unit_seen_by_legacy = False
            if unit_class is not None:
                candidates.append(self._file)
                if len(candidates) > _MAX_DECLARING_CANDIDATES:
                    raise _Refused("too many declaring-file candidates")
            assert self._root is not None
            for f in self._root.rglob(f"{simple}.java"):
                if unit_class is not None and f.resolve() == self._file.resolve():
                    unit_seen_by_legacy = True
                    continue  # Same admitted file is a candidate exactly once.
                candidates.append(f)
                if len(candidates) > _MAX_DECLARING_CANDIDATES:
                    msg = "too many declaring-file candidates"
                    raise _Refused(msg)
            declaring = None
            declaring_root = None
            for f in candidates:
                if unit_class is not None and f.resolve() == self._file.resolve():
                    # No reread or reparse to discover a class from this unit.
                    assert self._caller_unit is not None
                    tree_root = self._caller_unit[0]
                else:
                    try:
                        text = _read_java_source(self._root, f)
                        if text is None:
                            raise _Refused("declaring source unavailable")
                        tree_root = self._parser.parse(
                            text.encode("utf-8", errors="replace")).root_node
                    except (OSError, ValueError) as exc:
                        raise _Refused("declaring source unavailable") from exc
                pkg = _package_of(tree_root)
                if package and pkg != package:
                    continue
                if not package:
                    # Unqualified names must match the current package,
                    # including an empty candidate package. A named-package
                    # caller cannot borrow a default-package declaration.
                    if unit_class is not None and f.resolve() == self._file.resolve():
                        assert self._caller_unit is not None
                        cur_pkg = self._caller_unit[1]
                    else:
                        try:
                            cur = _read_java_source(self._root, self._file)
                            if cur is None:
                                raise _Refused("current source unavailable")
                            cur_pkg = _package_of(self._parser.parse(
                                cur.encode("utf-8", errors="replace")).root_node)
                        except Exception as exc:  # noqa: BLE001 — cannot prove package
                            raise _Refused("current source unavailable") from exc
                    if pkg != cur_pkg:
                        continue
                if declaring is not None:
                    msg = "ambiguous declaring file"
                    raise _Refused(msg)
                classes = [
                    node for node in tree_root.named_children
                    if node.type in ("class_declaration", "enum_declaration",
                                     "record_declaration", "interface_declaration")
                    and node.child_by_field_name("name") is not None
                    and _text(node.child_by_field_name("name")) == simple
                ]
                if len(classes) != 1:
                    raise _Refused("declaring class not found or ambiguous")
                declaring, declaring_root = f, classes[0]
            if declaring_root is not None and declaring is not None:
                result = (declaring_root, declaring)
                if (unit_class is not None and not unit_seen_by_legacy
                        and declaring.resolve() == self._file.resolve()):
                    self._secondary_unit_chains.add(chain)
        except _Refused:
            self._class_refusals.add(chain)
            result = None
        except Exception:  # noqa: BLE001 — refusal direction
            self._class_refusals.add(chain)
            result = None
        self._class_cache[chain] = result
        return result

    def requires_indexed_receiver(self, chain: str) -> bool | None:
        """Positive new-route provenance; None supplies no binding authority.

        A matching filename observed by the unchanged legacy glob remains a
        legacy route. No case-folded stem or cached method value proves that.
        """
        if self._source_unverified or not self.ok:
            return None
        try:
            located = self._locate_class(chain)
        except Exception:  # noqa: BLE001 — no fallback authority on failure
            return None
        if located is None:
            return None
        if chain not in self._secondary_unit_chains:
            return False
        # Native call-site facts cover lexical fields, not inherited fields.
        # For this NEW route only, any potentially inherited/anonymous owner
        # in the admitted unit defeats that limited binding proof. This is a
        # bounded conservative refusal, never an inherited-member binder.
        if self._caller_unit is None:
            return None
        root, _package, raw = self._caller_unit
        if not _caller_unit_snapshot_complete(root, raw):
            return None
        pending = [root]
        visited = 0
        while pending:
            node = pending.pop()
            visited += 1
            if visited > 4096:
                return None
            if node.type in ("superclass", "super_interfaces", "extends_interfaces"):
                return None
            if (node.type in ("object_creation_expression", "enum_constant")
                    and any(child.type == "class_body" for child in node.named_children)):
                return None
            if len(pending) + node.named_child_count > 4096 - visited:
                return None
            pending.extend(node.named_children)
        return True

    def source_class_may_exist(self, chain: str) -> bool:
        """A located source or refused lookup cannot vouch for a JDK miss."""
        if self._source_unverified:
            return True
        if chain not in self._class_cache and len(self._class_cache) >= _MAX_CLASS_CACHE:
            return True
        return self._locate_class(chain) is not None or chain in self._class_refusals

    # ---- restricted folding over a declaring class ----------------------

    def _class_static_final_rhs(self, root, field: str):
        """The initializer node of ``static final <T> field = ...;`` in
        the owner's body, or None. Class fields require both modifiers;
        direct interface constant declarations have them implicitly."""
        for n in _declared_members(root):
            implicit_final = (root.type == "interface_declaration"
                              and n.type == "constant_declaration")
            if n.type == "field_declaration" or implicit_final:
                # Token-exact modifier children (the collection-guard
                # twin's discipline): the modifiers run includes
                # annotation text, so a substring check over the whole
                # run would let an annotation containing "static" /
                # "final" qualify a mutable field as a foldable
                # constant.
                mod_tokens: set[str] = set()
                for c in n.children:
                    if c.type == "modifiers":
                        mod_tokens |= {_text(m) for m in c.children}
                for ch in n.children:
                    if ch.type != "variable_declarator":
                        continue
                    name = ch.child_by_field_name("name")
                    value = ch.child_by_field_name("value")
                    if (name is not None and _text(name) == field
                            and value is not None
                            and (implicit_final or (
                                "static" in mod_tokens and "final" in mod_tokens))):
                        return value
        return None

    def _fold_restricted(self, node, root, _depth: int,
                         allow_taint_free: bool,
                         shadowed_names: frozenset[str] = frozenset()) -> Any:
        """Fold with identifiers resolving ONLY to static-final fields
        of the same class — parameters and locals refuse."""
        from core.analysis.const_fold_java import (
            REFUSE, _constant_conversion_is_identity, _member_value_names_at, fold_expr,
        )

        def resolve_name(name: str, d: int) -> Any:
            if d > _MAX_FIELD_DEPTH or name in shadowed_names:
                return REFUSE
            rhs = self._class_static_final_rhs(root, name)
            if rhs is None:
                return REFUSE
            # Initializers have class scope, outside method-parameter bindings.
            return self._fold_restricted(rhs, root, d + 1,
                                         allow_taint_free)

        # The declaring class's initializers fold with THIS resolver as
        # the cross-file context: a getProperty in a static-final
        # initializer gets the same tree-wide setProperty proof as an
        # inline read (without it, USERDIR-style fields would refuse).
        value = fold_expr(node, resolve_name,
                          allow_taint_free=allow_taint_free,
                          xfile_resolver=self,
                          shadowed_receiver_names=shadowed_names | _member_value_names_at(node))
        # A field initializer and a return expression cross declared-type
        # boundaries. Their RHS values alone do not establish a supported
        # assignment or return conversion.
        parent = node.parent
        declaration = None
        if parent is not None and parent.type == "variable_declarator":
            declaration = parent.parent
        elif parent is not None and parent.type == "return_statement":
            body = parent.parent
            if body is not None and body.parent is not None \
                    and body.parent.type == "method_declaration":
                declaration = body.parent
        target_type = (declaration.child_by_field_name("type")
                       if declaration is not None else None)
        if not _constant_conversion_is_identity(
                value, target_type.text if target_type is not None else None):
            return REFUSE
        return value

    # ---- public resolutions ---------------------------------------------

    def tf_property_key_ok(self, key: str) -> bool:
        """True when ``System.getProperty(key)`` is provably not
        runtime-overwritten anywhere under the root: no variable-key
        System.setProperty exists, and no literal setProperty writes
        this key. System properties are runtime-writable (any code can
        copy request data into one), so without this proof a property
        read is NOT taint-free — the b22 corpus fixture pins that."""
        if not self.ok:
            return False
        if self._setproperty_scan is None:
            try:
                assert self._root is not None
                self._setproperty_scan = _scan_setproperty(
                    self._root, self._parser)
            except Exception:  # noqa: BLE001 — refusal direction
                self._setproperty_scan = ("poisoned",)
        scan = self._setproperty_scan
        if scan == ("poisoned",):
            return False
        return key not in scan

    def is_jdk_chain(self, chain: str) -> bool:
        """True when ``chain`` carries a JDK-namespace PREFIX — a
        fully-qualified ``java.*``/``javax.*`` chain or a simple name
        the analysed file imports from those packages. Prefix only:
        :meth:`resolve_field` owns the identity question (``javax.*``
        is user-definable, so the taint-free tier additionally
        requires a proven same-tree miss there). JDK class fields
        cannot carry the current request's taint under the gate's
        intra-procedural model (b36 tier, merged here: XFileConst
        cannot resolve JDK classes from source, so without this the
        ResultSet.TYPE_FORWARD_ONLY sibling class refuses forever)."""
        fqn = self._imports.get(chain, chain) if "." not in chain             else chain
        return fqn.startswith(("java.", "javax."))

    def _tree_declares_simple_name(self, chain: str) -> bool:
        """True when any ``<Simple>.java`` exists under the root for
        ``chain``'s simple name; False is the JDK tier's PROVEN miss.
        A hit is not yet a declaration — the normal locate path
        decides (package match, ambiguity) — but a hit means the
        blind tier must not fire. Errors read as a hit (refusal
        direction)."""
        fqn = self._imports.get(chain, chain)
        simple = fqn.rsplit(".", 1)[-1]
        cached = self._simple_name_cache.get(simple)
        if cached is None:
            try:
                assert self._root is not None
                cached = next(
                    self._root.rglob(f"{simple}.java"), None) is not None
            except OSError:
                cached = True
            self._simple_name_cache[simple] = cached
        return cached

    def _inherited_field(self, root, path: Path, field: str):
        """Find a public constant along at most four sole source superclass edges.

        Any own field declaration stops search, even if it cannot fold.
        No multiple-parent selection, generic parents, or external type guesses.
        """
        seen = {(path.resolve(), root.start_byte, root.end_byte)}
        context = self._context_for_file(path)
        for _edge in range(_MAX_FIELD_DEPTH):
            if context is None or root.type != "class_declaration":
                return None
            parents: list[Node] = []
            for clause in root.named_children:
                if clause.type in ("super_interfaces", "extends_interfaces"):
                    return None
                if clause.type != "superclass":
                    continue
                for child in clause.named_children:
                    parents.extend(child.named_children if child.type == "type_list"
                                   else (child,))
            if len(parents) != 1:
                return None
            parent = parents[0]
            if parent.type not in ("type_identifier", "scoped_type_identifier"):
                return None
            located = context._locate_class(_text(parent))
            if located is None:
                return None
            root, path = located
            identity = (path.resolve(), root.start_byte, root.end_byte)
            if identity in seen or root.type != "class_declaration":
                return None
            seen.add(identity)
            # Keep the conservative no-interface boundary on every owner,
            # including the owner that declares the requested constant.
            if any(clause.type in ("super_interfaces", "extends_interfaces")
                   for clause in root.named_children):
                return None
            context = context._context_for_file(path)
            if context is None:
                return None
            for member in _declared_members(root):
                if member.type not in ("field_declaration", "constant_declaration"):
                    continue
                for variable in member.named_children:
                    if variable.type != "variable_declarator":
                        continue
                    name = variable.child_by_field_name("name")
                    if name is None or _text(name) != field:
                        continue
                    modifiers = { _text(token)
                                  for child in member.children if child.type == "modifiers"
                                  for token in child.children }
                    if "public" not in modifiers:
                        return None
                    rhs = context._class_static_final_rhs(root, field)
                    return (root, path, rhs) if rhs is not None else None
        return None

    @staticmethod
    def _declares_field(root, field: str) -> bool:
        return any(
            name is not None and _text(name) == field
            for member in _declared_members(root)
            if member.type in ("field_declaration", "constant_declaration")
            for variable in member.named_children
            if variable.type == "variable_declarator"
            for name in (variable.child_by_field_name("name"),)
        )

    def _forward_runtime_field(self, located, field: str) -> bool:
        """Negative only: an own later runtime initializer is not ready yet.

        This is a bounded direct-owner phase check, not a class-initialization
        interpreter. Literal/constant-expression forward fields keep their old
        path; indirect field-only dependencies and inherited owners are not
        inferred from a cached folded value.
        """
        root, path = located
        if root.type != "class_declaration" or not self._field_initializers:
            return False
        rhs = self._class_static_final_rhs(root, field)
        if rhs is None:
            return False
        identity = (path.resolve(), root.start_byte, root.end_byte)
        if not any(frame[:3] == identity and frame[3] < rhs.start_byte
                   for frame in self._field_initializers):
            return False
        pending = [rhs]
        visited = 0
        while pending:
            node = pending.pop()
            visited += 1
            if visited > 256 or node.has_error or node.is_missing:
                return True  # unknown shape cannot vouch for a forward value
            if node.type in {"method_invocation", "object_creation_expression",
                             "array_creation_expression"}:
                return True  # these are not Java constant expressions
            if node.type in {"string_literal", "character_literal"}:
                continue  # literal fragments/escapes do not execute calls
            if len(pending) + node.named_child_count > 256 - visited:
                return True
            pending.extend(node.named_children)
        return False

    def resolve_field(self, chain: str, field: str,
                      allow_taint_free: bool) -> Any:
        """``chain.field`` → constant | TAINT_FREE | REFUSE."""
        from core.analysis.const_fold_java import REFUSE, TAINT_FREE
        if self._source_unverified:
            return REFUSE
        if chain in self._secondary_unit_chains:
            return REFUSE  # Positive new-route fact precedes every field cache.
        if self.is_jdk_chain(chain):
            # Namespace prefix is not identity: ``javax.*`` is
            # user-definable — only ``java.*`` is JVM-classloader-
            # reserved (prohibited package name) — so a repo can
            # declare ``package javax.legacy; class Holder`` and a
            # prefix-only tier would fold its MUTABLE static fields
            # attacker-free. The blind tier fires only on a PROVEN
            # same-tree miss; an in-tree candidate falls through to
            # the normal static-final path. Without a tree to check,
            # only ``java.*`` stays blind-resolvable.
            if self.ok:
                if not self._tree_declares_simple_name(chain):
                    return TAINT_FREE if allow_taint_free else REFUSE
                # fall through: the locate path decides (an unrelated
                # same-named file refuses there — still no blind mint)
            else:
                fqn = self._imports.get(chain, chain) \
                    if "." not in chain else chain
                if fqn.startswith("java."):
                    return TAINT_FREE if allow_taint_free else REFUSE
                return REFUSE
        located = self._locate_class(chain) if self.ok else None
        if chain in self._secondary_unit_chains:
            return REFUSE  # Named-method discovery grants no public field value.
        # Phase-dependent refusal precedes memoized after-initialization values
        # and never writes the referenced field's ordinary cache entry.
        if located is not None and self._forward_runtime_field(located, field):
            return REFUSE
        key = (chain, field)
        if key in self._field_cache:
            val = self._field_cache[key]
        else:
            # Pre-mark as refused: a cyclic cross-class chain
            # (A.F = B.G; B.G = A.F) re-enters here mid-computation
            # and must read refuse, not recurse.
            self._field_cache[key] = REFUSE
            val = REFUSE
            if located is not None:
                root, path = located
                rhs = self._class_static_final_rhs(root, field)
                if rhs is None and not self._declares_field(root, field):
                    inherited = self._inherited_field(root, path, field)
                    if inherited is not None:
                        root, path, rhs = inherited
                context = self._context_for_file(path)
                if rhs is not None and context is not None:
                    phase = None
                    if root.type == "class_declaration":
                        if len(self._field_initializers) >= _MAX_FIELD_DEPTH:
                            return REFUSE
                        phase = (path.resolve(), root.start_byte, root.end_byte,
                                 rhs.start_byte)
                        self._field_initializers.append(phase)
                    try:
                        val = context._fold_restricted(rhs, root, 0,
                                                       allow_taint_free=True)
                    finally:
                        if phase is not None:
                            self._field_initializers.pop()
            self._field_cache[key] = val
        if val is TAINT_FREE and not allow_taint_free:
            return REFUSE
        return val

    def covered_identifiers(self, source_text: str,
                            lineno: int, *, receiver_is_value=None):
        """Identifier texts on ``lineno``'s enclosing STATEMENT that
        occur only inside chains this resolver accepts under the
        taint-free tier (b36 port). A sink call routinely spans lines
        (three-argument prepareCall), so the scope is the smallest
        statement intersecting the line — uncovered occurrences win.
        A supplied source-scope oracle rejects value-bound receiver heads."""
        covered: set[str]
        uncovered: set[str]
        covered, uncovered = set(), set()
        if (self._source_unverified or self._parser is None
                or not isinstance(source_text, str)
                or java_unicode_unverified(source_text, language="java")):
            return covered
        try:
            tree = self._parser.parse(
                source_text.encode("utf-8", errors="replace"))
        except Exception:  # noqa: BLE001
            return covered
        stmt_types = ("expression_statement",
                      "local_variable_declaration",
                      "return_statement", "throw_statement")

        def find_stmt(node: Node):
            if node.start_point[0] + 1 > lineno \
                    or node.end_point[0] + 1 < lineno:
                return None
            for c in node.children:
                found = find_stmt(c)
                if found is not None:
                    return found
            return node if node.type in stmt_types else None

        scope = find_stmt(tree.root_node)
        if scope is None:
            return covered

        from core.analysis.const_fold_java import REFUSE

        def accepts(node: Node) -> bool:
            fld = node.child_by_field_name("field") \
                or node.child_by_field_name("name")
            obj = node.child_by_field_name("object") \
                or node.child_by_field_name("scope")
            if fld is None or fld.type != "identifier" or obj is None:
                return False
            chain = _chain_text(obj)
            if chain is None:
                return False
            from core.analysis.cfg_builder_java import _type_shadow_names_at

            if chain.split(".", 1)[0] in _type_shadow_names_at(obj):
                return False
            if receiver_is_value is not None \
                    and receiver_is_value(obj, chain.split(".", 1)[0]):
                return False
            val = self.resolve_field(chain, _text(fld), True)
            return val is not REFUSE

        def visit(node, inside: bool) -> None:
            here = inside
            if not here and node.type in ("field_access",
                                          "scoped_identifier"):
                here = accepts(node)
            if node.type == "identifier":
                (covered if here else uncovered).add(_text(node))
                return
            for c in node.children:
                visit(c, here)

        visit(scope, False)
        return covered - uncovered

    def _inherited_method_arities_disjoint(self, root, path: Path, method: str, argc: int) -> bool:
        """Prove no inherited same-name candidate accepts this argument count.

        Only bounded sole source superclass edges are inspected. This proves
        no argument types, overload winner, or dynamic dispatch identity.
        """
        seen = {(path.resolve(), root.start_byte, root.end_byte)}
        context = self._context_for_file(path)
        for edge in range(_MAX_FIELD_DEPTH + 1):
            clauses = [child for child in root.named_children
                       if child.type in {"superclass", "super_interfaces", "extends_interfaces"}]
            if not clauses:
                return True  # Preserve the original implicit-Object/plain-owner route.
            if (edge == _MAX_FIELD_DEPTH or context is None
                    or root.type != "class_declaration" or root.has_error
                    or any(clause.type != "superclass" for clause in clauses)
                    or len(clauses) != 1):
                return False
            parents: list[Node] = []
            for child in clauses[0].named_children:
                parents.extend(child.named_children if child.type == "type_list" else (child,))
            if len(parents) != 1 or parents[0].type not in {"type_identifier", "scoped_type_identifier"}:
                return False
            located = context._locate_class(_text(parents[0]))
            if located is None:
                return False
            root, path = located
            identity = (path.resolve(), root.start_byte, root.end_byte)
            if (identity in seen or root.type != "class_declaration" or root.has_error
                    or root.parent is None or root.parent.has_error):
                return False
            seen.add(identity)
            context = context._context_for_file(path)
            if context is None:
                return False
            for member in _declared_members(root):
                if member.type != "method_declaration":
                    continue
                name = member.child_by_field_name("name")
                if name is None:
                    return False
                if _text(name) != method:
                    continue
                params = member.child_by_field_name("parameters")
                if params is None or params.has_error:
                    return False
                fixed = 0
                variadic = False
                for param in params.named_children:
                    if param.type == "receiver_parameter" and fixed == 0 and not variadic:
                        continue
                    if param.type == "formal_parameter" and not variadic:
                        fixed += 1
                    elif param.type == "spread_parameter" and not variadic:
                        variadic = True
                    else:
                        return False  # Unknown signature is not disjointness evidence.
                if _method_parameter_names(member) is None:
                    return False
                if (argc >= fixed if variadic else argc == fixed):
                    return False
        return False

    def resolve_method(self, chain: str, method: str, argc: int,
                       allow_taint_free: bool) -> Any:
        """``chain.method(...)`` (argc args) → constant | TAINT_FREE |
        REFUSE. The class must declare exactly one method with that
        name (any arity — overloads refuse wholesale) whose body is a
        single ``return <restricted-foldable>;``."""
        from core.analysis.const_fold_java import REFUSE, TAINT_FREE
        if self._source_unverified:
            return REFUSE
        key = (chain, method, argc)
        if key in self._method_cache:
            val = self._method_cache[key]
        else:
            self._method_cache[key] = REFUSE  # cycle guard, as fields
            val = REFUSE
            located = self._locate_class(chain) if self.ok else None
            if located is not None:
                root, path = located
                context = self._context_for_file(path)
                decls = []
                for n in _declared_members(root):
                    if n.type == "method_declaration":
                        nm = n.child_by_field_name("name")
                        if nm is not None and _text(nm) == method:
                            decls.append(n)
                if (len(decls) == 1 and _method_accepts_arity(decls[0], argc)
                        and self._inherited_method_arities_disjoint(root, path, method, argc)):
                    body = decls[0].child_by_field_name("body")
                    stmts = [c for c in (body.children if body else ())
                             if c.is_named and c.type not in {"line_comment", "block_comment"}]
                    if len(stmts) == 1 and stmts[0].type == "return_statement":
                        exprs = [c for c in stmts[0].children
                                 if c.is_named and c.type not in {"line_comment", "block_comment"}]
                        if len(exprs) == 1:
                            names = _method_parameter_names(decls[0])
                            if names is not None and context is not None:
                                val = context._fold_restricted(
                                    exprs[0], root, 0, allow_taint_free=True,
                                    shadowed_names=names)
            self._method_cache[key] = val
        if val is TAINT_FREE and not allow_taint_free:
            return REFUSE
        return val


_MAX_SCAN_FILES = 5000


def _scan_setproperty(root: Path, parser):
    """All System.setProperty writes under the root: the frozenset of
    literally-written keys, or ``("poisoned",)`` when any write has a
    non-literal key (it could write anything) or the tree defeats the
    scan (size cap, unreadable, unparseable — refusal direction)."""
    keys = set()
    n = 0
    for f in root.rglob("*.java"):
        n += 1
        if n > _MAX_SCAN_FILES:
            return ("poisoned",)
        text = _read_java_source(root, f)
        if text is None:
            return ("poisoned",)
        if "setProperty" not in text:
            continue
        try:
            tree = parser.parse(text.encode("utf-8", errors="replace"))
        except ValueError:
            return ("poisoned",)
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            if node.type == "method_invocation":
                nm = node.child_by_field_name("name")
                obj = node.child_by_field_name("object")
                if nm is not None and _text(nm) == "setProperty" \
                        and obj is not None:
                    chain = _text(obj)
                    if chain.rsplit(".", 1)[-1] == "System":
                        args_node = node.child_by_field_name("arguments")
                        args = [c for c in
                                (args_node.children if args_node else ())
                                if c.is_named]
                        if not args or args[0].type != "string_literal":
                            return ("poisoned",)
                        raw = _text(args[0])
                        if len(raw) < 2 or "\\" in raw:
                            return ("poisoned",)
                        keys.add(raw[1:-1])
            stack.extend(node.children)
    return frozenset(keys)


def make_xfile_resolver(java_file_path: str | None,
                        repo_root: str | None) -> XFileConst | None:
    if not java_file_path:
        return None
    try:
        r = XFileConst(java_file_path, repo_root)
        # An admitted readable caller with ok=False (no root / no parser)
        # may still serve the JDK tier. Unavailable/unverified source refuses
        # in every public value path; tree lookups retain the ok gate.
        return r if (r.ok or r._imports or r._parser is not None) \
            else None
    except Exception:  # noqa: BLE001 — refusal direction
        return None
