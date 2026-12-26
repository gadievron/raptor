"""Mechanical source-wrapper summaries for Java (detection side).

The sanitizer-cut summary machinery (``java_wrapper_summaries``)
proves what a helper's return CANNOT carry; this module proves the
opposite direction for taint *sources*: a same-source-tree class
method whose return value provably derives from a known taint-source
call is a **source wrapper**, and its return value is a remote source
the engines cannot otherwise see (the taint enters through a
constructor-stored field, which the measured engines decline to
track — the FN census's helper_class_source bucket).

Emission is ADDITIVE ONLY: qualifying methods become models-as-data
``sourceModel`` rows (``core.dataflow.extension_pack``, provenance
``mechanical``) consumed by the standard CodeQL suite. A wrong row
adds a candidate finding that downstream validation adjudicates; it
can never suppress anything. Precision still matters — every
qualification is a proof over the parsed source, and anything the
proof cannot cover refuses with a named reason:

* return not straight-line derivable (branches/loops feeding it);
* the source value passes through ANY unrecognized call on the way
  to the return (a validating/sanitizing wrapper is not a raw
  source — ``wrapped_call``);
* constant or non-source returns;
* receiver fields not assigned exactly once, in a constructor, from
  a constructor parameter of a source-receiver type, and never
  reassigned anywhere in the class (``field_not_frozen``);
* same-class (name, arity) duplicates (overload ambiguity), varargs,
  abstract/interface bodies, anonymous classes.

Seed vocabulary is deliberately tiny (<= 9 names); project-specific
source APIs must arrive through learned vocabulary, never by growing
these literals.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from heapq import nsmallest
from pathlib import Path
from typing import Any

from core.source import DEFAULT_MAX_SOURCE_CHARS, read_contained_bytes

# Shared parsing bones (deliberate private-name imports; the summary
# modules form one family — see java_wrapper_summaries).
from core.analysis.java_wrapper_summaries import (
    _CLASS_DECL,
    _IDENT,
    _Refused,
    _class_inventory,
    _iter_named,
    _modifiers,
    _param_names,
    _parser,
    _straight_line_locals,
    _text,
)
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence
    from tree_sitter import Node

# ── seed vocabulary ──────────────────────────────────────────────────

#: Receiver types whose listed methods return attacker-controlled
#: data. Seed set (<= 9 names total with the methods below): servlet
#: request surface only. Growth must come from learned vocabulary
#: (study/IRIS), never from editing these literals.
SOURCE_RECEIVER_TYPES: frozenset[str] = frozenset({
    "HttpServletRequest",
    "ServletRequest",
})

#: Methods on those receivers whose return carries remote input.
SOURCE_METHODS: frozenset[str] = frozenset({
    "getParameter",
    "getHeader",
    "getQueryString",
    "getParameterValues",
})

_METHOD_DECL = "method_declaration"
_CTOR_DECL = "constructor_declaration"
_FIELD_DECL = "field_declaration"
_INVOCATION = "method_invocation"
_FIELD_ACCESS = "field_access"
_ASSIGN = "assignment_expression"

_MAX_FILES_DEFAULT = 5000


# ── result model ─────────────────────────────────────────────────────


@dataclass(frozen=True)
class SourceSummary:
    """One qualifying source-wrapper method."""

    package: str
    owner: str
    name: str
    arity: int
    signature: str          # "(String)" — erased simple types
    via: str                # "param" | "field" | "compose"


@dataclass
class DeriveResult:
    summaries: list[SourceSummary] = field(default_factory=list)
    refusals: dict[str, int] = field(default_factory=dict)

    def refuse(self, reason: str) -> None:
        self.refusals[reason] = self.refusals.get(reason, 0) + 1


# ── receiver resolution ──────────────────────────────────────────────


def _simple_type(text: str) -> str:
    """``javax.servlet.http.HttpServletRequest`` → last segment."""
    return text.rsplit(".", 1)[-1].strip()


def _param_types(decl: Node) -> tuple[str, ...] | None:
    params = decl.child_by_field_name("parameters")
    if params is None:
        return None
    out: list[str] = []
    for p in params.children:
        if not p.is_named:
            continue
        if p.type != "formal_parameter":
            return None
        tnode = p.child_by_field_name("type")
        if tnode is None:
            return None
        out.append(_simple_type(_text(tnode)))
    return tuple(out)



def _request_receiver_type(type_node: Node | None) -> bool:
    """Keep bare receiver seeds distinct from visible same-unit types.

    Qualified spellings retain the existing erasure policy. This is a
    lexical shadow check, not a new import requirement or a type binder.
    """
    if type_node is None:
        return False
    spelling = _text(type_node).strip()
    if _simple_type(spelling) not in SOURCE_RECEIVER_TYPES:
        return False
    if spelling not in SOURCE_RECEIVER_TYPES:
        return True
    scope = type_node.parent
    while scope is not None:
        for child in scope.children:
            if child.type in {
                "class_declaration", "interface_declaration", "enum_declaration",
                "record_declaration", "annotation_type_declaration",
            }:
                declared_name = child.child_by_field_name("name")
                if declared_name is not None and _text(declared_name) == spelling:
                    return False
        scope = scope.parent
    return True


def _request_typed_params(decl) -> dict[str, str]:
    """Parameter name → simple type, for source-receiver-typed params."""
    names = _param_names(decl)
    types = _param_types(decl)
    params = decl.child_by_field_name("parameters")
    if names is None or types is None or params is None or len(names) != len(types):
        return {}
    return {
        name: kind for name, kind, param in zip(names, types, params.named_children)
        if _request_receiver_type(param.child_by_field_name("type"))
    }


def _frozen_request_fields(cls_node: Node) -> frozenset[str]:
    """Field names of a source-receiver type that are assigned exactly
    once, inside a constructor, from a constructor parameter of the
    same type family, and never assigned anywhere else in the class.
    """
    declared: dict[str, str] = {}
    body = cls_node.child_by_field_name("body")
    if body is None:
        return frozenset()
    for child in body.children:
        if child.type != _FIELD_DECL:
            continue
        tnode = child.child_by_field_name("type")
        if tnode is None or not _request_receiver_type(tnode):
            continue
        for d in child.children:
            if d.type == "variable_declarator":
                name_node = d.child_by_field_name("name")
                if d.child_by_field_name("value") is not None:
                    continue        # initialized at declaration: not ctor-frozen
                if name_node is not None:
                    declared[_text(name_node)] = _simple_type(_text(tnode))

    if not declared:
        return frozenset()

    assigns: dict[str, list[tuple[bool, str | None]]] = {n: [] for n in declared}
    for node in _iter_named(cls_node):
        if node.type != _ASSIGN:
            continue
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None:
            continue
        if left.type == _IDENT:
            target = _text(left)
        elif left.type == _FIELD_ACCESS and _text(left).startswith("this."):
            target = _text(left)[len("this."):]
        else:
            continue
        if target not in declared:
            continue
        in_ctor = False
        ctor = node.parent
        while ctor is not None:
            if ctor.type == _CTOR_DECL:
                in_ctor = True
                break
            if ctor.type in (_METHOD_DECL, _CLASS_DECL):
                break
            ctor = ctor.parent
        rhs_ident = _text(right) if right is not None and right.type == _IDENT else None
        rhs_ok = False
        if in_ctor and rhs_ident and ctor is not None:
            ctor_params = _request_typed_params(ctor)
            rhs_ok = ctor_params.get(rhs_ident) == declared[target]
        assigns[target].append((in_ctor and rhs_ok, rhs_ident))

    frozen = set()
    for name, seen in assigns.items():
        if len(seen) == 1 and seen[0][0]:
            frozen.add(name)
    return frozenset(frozen)


# ── qualification ────────────────────────────────────────────────────


def _classify_source_return(
    expr,
    request_params: dict[str, str],
    frozen_fields: frozenset[str],
    locals_map: dict[str, Any],
    composable: dict[tuple[str, int], SourceSummary],
    *, null_param_callees: frozenset[tuple[str, int]] = frozenset(),
    parameter_names: frozenset[str] = frozenset(),
) -> str:
    """Return ``"param" | "field" | "compose"`` when *expr* provably
    carries a source value; raise :class:`_Refused` otherwise."""
    seen: set = set()
    node = expr
    while True:
        if id(node) in seen:
            msg = "cyclic local chain"
            raise _Refused(msg)
        seen.add(id(node))
        if node.type == "parenthesized_expression":
            inner = next((c for c in node.children if c.is_named), None)
            if inner is None:
                msg = "empty parenthesized return"
                raise _Refused(msg)
            node = inner
            continue
        if node.type == _IDENT:
            name = _text(node)
            if name in locals_map:
                node = locals_map[name]
                continue
            msg = "return of non-derivable identifier"
            raise _Refused(msg)
        if node.type == _INVOCATION:
            mname = _text(node.child_by_field_name("name"))
            obj = node.child_by_field_name("object")
            args = node.child_by_field_name("arguments")
            argc = sum(1 for c in args.children if c.is_named) if args is not None else 0
            if mname in SOURCE_METHODS and obj is not None:
                if obj.type == _IDENT:
                    receiver = _text(obj)
                    if receiver in request_params:
                        return "param"
                    if receiver in frozen_fields:
                        if receiver in locals_map or receiver in parameter_names:
                            msg = "source_receiver_local_override"
                            raise _Refused(msg)
                        return "field"
                if obj.type == _FIELD_ACCESS and _text(obj).startswith("this."):
                    if _text(obj)[len("this."):] in frozen_fields:
                        return "field"
                msg = "source call on unproven receiver"
                raise _Refused(msg)
            if obj is None and (mname, argc) in composable:
                callee = composable[(mname, argc)]
                # A parameter-derived source needs a receiver value. With
                # every actual argument a direct null literal, none can
                # supply that receiver; do not emit a composed source row.
                # Other argument shapes retain the existing heuristic policy.
                if (callee.via == "param" and (mname, argc) in null_param_callees
                        and argc > 0 and args is not None
                        and all(child.type == "null_literal"
                                for child in args.children if child.is_named)):
                    msg = "null_source_receiver_arguments"
                    raise _Refused(msg)
                return "compose"
            msg = "wrapped_call"
            raise _Refused(msg)
        msg = f"unsupported return shape: {node.type}"
        raise _Refused(msg)


def _closed_null_param_callees(root, cls_node, methods) -> frozenset[tuple[str, int]]:
    """Negative-only proof, not a general composition/overload binder."""
    if (cls_node.parent is None or cls_node.parent.type != "program"
            or any(child.type in {"superclass", "super_interfaces", "extends_interfaces", "type_parameters"}
                   for child in cls_node.children)):
        return frozenset()
    raw_source = root.text
    if (root.has_error or not isinstance(raw_source, bytes) or len(raw_source) > 65536
            or b"\\u" in raw_source
            or any(byte not in (9, 10, 13) and not 32 <= byte <= 126 for byte in raw_source)):
        return frozenset()
    imports_by_name: dict[str, list[str]] = {name: [] for name in SOURCE_RECEIVER_TYPES}
    for child in root.children:
        if child.type == "import_declaration":
            spelling = _text(child).strip()
            if spelling.endswith(".*;"):
                return frozenset()  # No unknown imported type namespace proof.
            for name in SOURCE_RECEIVER_TYPES:
                if spelling.rsplit(".", 1)[-1] == name + ";":
                    imports_by_name[name].append(spelling)
    imported = set()
    for name, spellings in imports_by_name.items():
        suffix = "servlet.http.HttpServletRequest" if name == "HttpServletRequest" else "servlet.ServletRequest"
        if len(spellings) == 1 and spellings[0] in {
                f"import javax.{suffix};", f"import jakarta.{suffix};"}:
            imported.add(name)
    # A same-unit type spelling is not the imported platform receiver.
    for child in _iter_named(root):
        if child.type in {"class_declaration", "interface_declaration", "enum_declaration", "record_declaration", "annotation_type_declaration"}:
            name = child.child_by_field_name("name")
            if name is not None:
                imported.discard(_text(name))
    proven = set()
    for key, decls in methods.items():
        if len(decls) != 1:
            continue
        decl = decls[0]
        if not ("final" in _modifiers(cls_node)
                or any(modifier in _modifiers(decl) for modifier in ("private", "static", "final"))):
            continue  # An overridable callee may execute a different body.
        if any(child.type == "type_parameters" for child in decl.children):
            continue
        body = decl.child_by_field_name("body")
        statements = [child for child in body.children if child.is_named
                      and child.type not in {"line_comment", "block_comment"}] if body is not None else []
        if len(statements) != 1 or statements[0].type != "return_statement":
            continue  # No assignment, alias, local type, or other receiver rewrite.
        values = [child for child in statements[0].children if child.is_named
                  and child.type not in {"line_comment", "block_comment"}]
        if len(values) != 1 or values[0].type != _INVOCATION:
            continue
        call = values[0]
        obj = call.child_by_field_name("object")
        method = call.child_by_field_name("name")
        # Do not use _param_types' simple-name reduction for this proof.
        # Foreign-qualified types may legally have static source methods
        # callable through null; only the actual bare imported type binds.
        params = set()
        formal_list = decl.child_by_field_name("parameters")
        if formal_list is not None:
            for formal in formal_list.children:
                if formal.type != "formal_parameter":
                    continue
                type_node = formal.child_by_field_name("type")
                name_node = formal.child_by_field_name("name")
                if (type_node is not None and type_node.type == "type_identifier"
                        and _text(type_node) in imported and name_node is not None
                        and name_node.type == _IDENT):
                    params.add(_text(name_node))
        if (obj is not None and obj.type == _IDENT
                and _text(obj) in params and method is not None
                and _text(method) in SOURCE_METHODS):
            proven.add(key)
    return frozenset(proven)


def _derive_source_summaries(java_source: str) -> DeriveResult:
    """Derive source-wrapper summaries for one compilation unit."""
    result = DeriveResult()
    parser = _parser()
    if parser is None:
        result.refuse("parser_unavailable")
        return result
    tree = parser.parse(java_source.encode("utf-8", errors="replace"))
    root = tree.root_node

    package = ""
    for n in root.children:
        if n.type == "package_declaration":
            for c in n.children:
                if c.is_named:
                    package = _text(c)
            break

    by_name, _extended = _class_inventory(root)
    for cname, infos in by_name.items():
        if len(infos) != 1:
            result.refuse("duplicate_class_name")
            continue
        cls = infos[0]
        frozen_fields = _frozen_request_fields(cls.node)
        body = cls.node.child_by_field_name("body")
        if body is None:
            continue

        methods: dict[tuple[str, int], list[Any]] = {}
        for m in body.children:
            if m.type != _METHOD_DECL:
                continue
            names = _param_names(m)
            mn = m.child_by_field_name("name")
            if names is None or mn is None:
                result.refuse("varargs_or_unreadable_params")
                continue
            methods.setdefault((_text(mn), len(names)), []).append(m)

        null_param_callees = _closed_null_param_callees(root, cls.node, methods)
        composable: dict[tuple[str, int], SourceSummary] = {}
        for _pass in (1, 2):
            for (mname, arity), decls in methods.items():
                if (mname, arity) in composable:
                    continue
                if len(decls) != 1:
                    result.refuse("overload_ambiguity")
                    continue
                decl = decls[0]
                mods = _modifiers(decl)
                if "abstract" in mods or "native" in mods:
                    result.refuse("no_body")
                    continue
                mbody = decl.child_by_field_name("body")
                if mbody is None:
                    result.refuse("no_body")
                    continue
                names = _param_names(decl) or ()
                types = _param_types(decl)
                if types is None:
                    result.refuse("varargs_or_unreadable_params")
                    continue
                try:
                    locals_map, ret_expr = _straight_line_locals(
                        mbody, names, strict_state=False)
                    via = _classify_source_return(
                        ret_expr, _request_typed_params(decl),
                        frozen_fields, locals_map, composable,
                        null_param_callees=null_param_callees,
                        parameter_names=frozenset(names))
                except _Refused as r:
                    if _pass == 2:
                        result.refuse(r.reason)
                    continue
                summary = SourceSummary(
                    package=package,
                    owner=cname,
                    name=mname,
                    arity=arity,
                    signature="(" + ",".join(types) + ")",
                    via=via,
                )
                composable[(mname, arity)] = summary
        result.summaries.extend(composable.values())
    return result


# ── tree scan + emission rows ────────────────────────────────────────


def scan_tree(
    root: Path,
    *,
    max_files: int = _MAX_FILES_DEFAULT,
) -> tuple[list[SourceSummary], dict[str, int], int]:
    """Scan a source tree for source wrappers.

    Returns ``(summaries, refusal_counts, files_scanned)``. Hidden,
    build, and test trees are skipped; the file cap is loud in the
    counts (``file_cap_hit``). Reads stay within the source root and
    refuse files beyond the shared source-byte budget (``source_cap_hit``).
    """
    skip_parts = {".git", "target", "build", "out", "node_modules", "test",
                  "tests", ".idea"}
    summaries: list[SourceSummary] = []
    refusals: dict[str, int] = {}
    scanned = 0
    root_path = Path(root)
    def eligible_paths():
        for path in root_path.rglob("*.java"):
            # Skip names apply below the root, not to its own location.
            try:
                rel_parts = path.relative_to(root_path).parts
            except ValueError:
                rel_parts = path.parts
            if not any(part in skip_parts or part.startswith(".")
                       for part in rel_parts):
                yield path

    # Retain one extra eligible path to preserve the cap-hit diagnostic.
    # Enumeration remains complete; only retained selection is bounded.
    paths = (nsmallest(max(1, max_files + 1), eligible_paths())
             if type(max_files) is int else sorted(eligible_paths()))
    for path in paths:
        if scanned >= max_files:
            refusals["file_cap_hit"] = refusals.get("file_cap_hit", 0) + 1
            break
        scanned += 1
        content = read_contained_bytes(root_path, path.absolute(), DEFAULT_MAX_SOURCE_CHARS)
        if content is None:
            refusals["unreadable"] = refusals.get("unreadable", 0) + 1
            continue
        data, truncated = content
        if truncated:
            refusals["source_cap_hit"] = refusals.get("source_cap_hit", 0) + 1
            continue
        text = data.decode("utf-8", errors="replace")
        if "ServletRequest" not in text:
            continue        # cheap pre-filter: no receiver type mentioned
        r = _derive_source_summaries(text)
        summaries.extend(r.summaries)
        for k, v in r.refusals.items():
            refusals[k] = refusals.get(k, 0) + v
    return summaries, refusals, scanned


def rows_from_source_summaries(summaries: Sequence[SourceSummary]):
    """Convert summaries to models-as-data source rows."""
    from core.dataflow.extension_pack import ModelRow, ROLE_SOURCE
    rows = [ModelRow(
            role=ROLE_SOURCE,
            provenance="mechanical",
            namespace=s.package,
            type_name=s.owner,
            name=s.name,
            signature=s.signature,
            access_output="ReturnValue",
            model_kind="remote",
            subtypes=False,
        ) for s in summaries]
    return rows
