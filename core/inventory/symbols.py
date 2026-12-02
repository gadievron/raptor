"""Physical declarations and lexical scopes from an already captured AST.

This is structural evidence, not a compiler name resolver. Incomplete syntax,
using/import directives and dynamic Ruby scopes retain their declarations but
cannot establish a unique lookup. No target code or tooling is executed.
"""
from __future__ import annotations

import hashlib
from typing import Any

from core.json import dumps_canonical


_FUNCTIONS = {
    "cpp": {"function_definition"},
    "csharp": {"method_declaration", "constructor_declaration", "local_function_statement",
               "operator_declaration", "conversion_operator_declaration", "indexer_declaration"},
    "php": {"function_definition", "method_declaration"},
    "ruby": {"method", "singleton_method"},
}
_CLASSES = {
    "cpp": {"class_specifier", "struct_specifier"},
    "csharp": {"class_declaration", "struct_declaration", "interface_declaration", "record_declaration"},
    "php": {"class_declaration", "interface_declaration", "trait_declaration"},
    "ruby": {"class", "module", "singleton_class"},
}
_NAMESPACES = {"namespace_definition", "namespace_declaration", "file_scoped_namespace_declaration"}
_IMPORTS = {"using_declaration", "using_directive", "alias_declaration", "namespace_alias_definition",
            "namespace_use_declaration", "namespace_use_group", "preproc_include"}
_VALUE_BINDINGS = {
    "cpp": {"parameter_declaration", "optional_parameter_declaration", "init_declarator", "declaration", "field_declaration", "type_definition", "enum_specifier"},
    "csharp": {"parameter", "variable_declarator", "single_variable_designation"},
    "php": {"variable_name"}, "ruby": set(),
}

_CALLS = {
    "cpp": {"call_expression"}, "csharp": {"invocation_expression"},
    "php": {"function_call_expression", "member_call_expression", "scoped_call_expression"},
    "ruby": {"call"},
}


def _node_text(node: Any) -> str:
    return node.text.decode("utf-8", errors="replace") if node is not None else ""


def _parts(name: str) -> list[str]:
    return [part for part in name.replace("::", ".").replace("\\", ".").split(".") if part]


def _name_node(node: Any, language: str) -> Any:
    name = node.child_by_field_name("name")
    if name is not None or language != "cpp":
        return name
    declarator = node.child_by_field_name("declarator")
    while declarator is not None:
        child = declarator.child_by_field_name("declarator")
        if child is None:
            if declarator.type == "parenthesized_declarator" and len(declarator.named_children) == 1:
                declarator = declarator.named_children[0]
                continue
            return declarator
        declarator = child
    return None


def analyse_symbols(content: str, language: str, tree: Any) -> dict[str, Any]:
    """Describe lexical source identities without reparsing or reading files.

    IDs bind the complete captured UTF-8 source and exact byte span. They are
    file-relative: consumers must pair them with the physical source path.
    Qualified names are display/lookup candidates; ``lookup_complete`` controls
    whether the represented environment supports a definitive binding.
    """
    language = "csharp" if language == "c_sharp" else language
    raw = content.encode("utf-8", errors="replace")
    source_sha = hashlib.sha256(raw).hexdigest()
    scopes: list[dict[str, Any]] = []
    definitions: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    bound_names: dict[str, set[str]] = {}

    def identity(kind: str, start: int, end: int) -> str:
        return hashlib.sha256(dumps_canonical([source_sha, language, kind, start, end]).encode()).hexdigest()

    def scope(kind: str, start: int, end: int, parent: dict | None,
              segments: list[str], complete: bool, owner: str | None = None) -> dict:
        record: dict[str, Any] = {"id": identity("scope:" + kind, start, end),
                  "parent_id": parent["id"] if parent else None,
                  "kind": kind, "segments": segments, "start_byte": start,
                  "end_byte": end, "imports": {}, "lookup_complete": complete,
                  "owner_definition_id": owner, "value_bindings": [],
                  "identity_complete": bool(valid_identity[0] and (parent is None or parent.get("identity_complete")))}
        scopes.append(record)
        bound_names[record["id"]] = set()
        return record

    root_node = tree.root_node if tree is not None else None
    valid = (language in _FUNCTIONS and root_node is not None
             and root_node.start_byte == 0 and root_node.end_byte == len(raw)
             and root_node.text == raw)
    if valid:
        # Reuse the maintained grammar factory, not mutable Parser.language.
        # Equal source bytes cannot authenticate a different AST grammar.
        from core.inventory.extractors import _ts_language

        expected_language = _ts_language(language)
        valid = expected_language is not None and tree.language == expected_language
    valid_identity = [bool(valid and root_node is not None and not root_node.has_error)]
    root = scope("file", 0, len(raw), None, [], bool(valid and root_node is not None and not root_node.has_error))
    result = {"schema": 2, "source_sha256": source_sha, "scopes": scopes,
              "definitions": definitions, "call_regions": calls,
              "lookup_complete": root["lookup_complete"]}
    if not valid:
        return result

    traversal_depth = [0]

    def walk_children(node: Any, current: dict, caller: str | None) -> None:
        # PHP semicolon and C# file-scoped namespaces have no body node: their
        # region ends at the next namespace declaration (or the parent end).
        children = node.named_children
        active = current
        # Ordinary lexical nesting is shallow. Stop hostile syntax chains
        # before Python recursion exhaustion and disclose the omitted region.
        if traversal_depth[0] >= 128:
            current["lookup_complete"] = False
            result.setdefault("excluded_regions", []).append(
                {"start_byte": node.start_byte, "end_byte": node.end_byte,
                 "reason": "syntax_depth_limit"})
            return
        traversal_depth[0] += 1
        next_namespace = node.end_byte
        region_ends: dict[int, int] = {}
        for child in reversed(children):
            if child.type in _NAMESPACES:
                region_ends[child.start_byte] = next_namespace
                next_namespace = child.start_byte
        for child in children:
            if child.type in _NAMESPACES and child.child_by_field_name("body") is None:
                following = region_ends[child.start_byte]
                segments = _parts(_node_text(child.child_by_field_name("name")))
                active = scope("namespace", child.start_byte, following, current,
                               current["segments"] + segments,
                               current["lookup_complete"] and not child.has_error)
                continue
            walk(child, active, caller)
        traversal_depth[0] -= 1

    def templated(node: Any) -> bool:
        while node is not None:
            if node.type in {"template_declaration", "template_function", "template_method"}:
                return True
            node = node.parent
        return False

    def capture_php_function_import(node: Any, current: dict) -> None:
        """Keep bounded explicit function imports as lexical candidates only."""
        imports = current["imports"]
        if imports.get("php_function_aliases_refused"):
            return

        def refuse() -> None:
            imports.pop("php_function_aliases", None)
            imports["php_function_aliases_refused"] = True

        if (not valid_identity[0] or current["kind"] not in ("file", "namespace")
                or node.has_error):
            refuse()
            return
        named = node.named_children
        prefix: list[str] = []
        grouped = (len(named) == 2 and named[0].type == "namespace_name"
                   and named[1].type == "namespace_use_group"
                   and any(child.type == "function" for child in node.children))
        if grouped:
            prefix = _parts(_node_text(named[0]))
            clauses = named[1].named_children
            if not prefix or len(prefix) > 31 or any(not part.isidentifier() for part in prefix):
                refuse()
                return
        elif 1 <= len(named) <= 128 and all(child.type == "namespace_use_clause" for child in named):
            clauses = named
        else:
            refuse()
            return
        aliases = imports.get("php_function_aliases", {})
        if not clauses or len(clauses) > 128 - len(aliases):
            refuse()
            return
        pending: dict[str, dict[str, Any]] = {}
        for position, clause in enumerate(clauses):
            kinds = [child.type for child in clause.children
                     if child.type in ("function", "const")]
            if (clause.type != "namespace_use_clause"
                    or (grouped and kinds)
                    or (not grouped and kinds != (["function"] if position == 0 else []))):
                refuse()
                return
            alias_node = clause.child_by_field_name("alias")
            targets = [child for child in clause.named_children if child != alias_node]
            if len(targets) != 1 or targets[0].type not in ("name", "qualified_name"):
                refuse()
                return
            parts = prefix + _parts(_node_text(targets[0]))
            alias = _node_text(alias_node) if alias_node is not None else (parts[-1] if parts else "")
            target = ".".join(parts)
            key = alias.casefold()
            if (not parts or len(parts) > 32 or any(not part.isidentifier() for part in parts)
                    or not alias.isidentifier() or len(alias) > 256 or len(target) > 1024
                    or key in aliases or key in pending):
                refuse()
                return
            pending[key] = {"target": target, "end_byte": node.end_byte}
        imports.setdefault("php_function_aliases", {}).update(pending)

    def capture_php_namespace_import(node: Any, current: dict) -> None:
        """Keep default-kind prefix imports separate from function aliases."""
        imports = current["imports"]
        named = node.named_children
        # Function/constant imports occupy different PHP name spaces.
        if (any(child.type in ("function", "const") for child in node.children)
                or (named and any(child.type in ("function", "const")
                                  for child in named[0].children))):
            return
        if imports.get("php_namespace_aliases_refused"):
            return

        def refuse() -> None:
            imports.pop("php_namespace_aliases", None)
            imports["php_namespace_aliases_refused"] = True

        if (not valid_identity[0] or current["kind"] not in ("file", "namespace")
                or node.has_error):
            refuse()
            return
        prefix: list[str] = []
        grouped = (len(named) == 2 and named[0].type == "namespace_name"
                   and named[1].type == "namespace_use_group")
        if grouped:
            prefix = _parts(_node_text(named[0]))
            clauses = named[1].named_children
            if not prefix or len(prefix) > 30 or any(not part.isidentifier() for part in prefix):
                refuse()
                return
        elif 1 <= len(named) <= 128 and all(child.type == "namespace_use_clause" for child in named):
            clauses = named
        else:
            refuse()
            return
        aliases = imports.get("php_namespace_aliases", {})
        if not clauses or len(clauses) > 128 - len(aliases):
            refuse()
            return
        pending: dict[str, dict[str, Any]] = {}
        for clause in clauses:
            if (clause.type != "namespace_use_clause"
                    or any(child.type in ("function", "const") for child in clause.children)):
                refuse()
                return
            alias_node = clause.child_by_field_name("alias")
            targets = [child for child in clause.named_children if child != alias_node]
            if len(targets) != 1 or targets[0].type not in ("name", "qualified_name"):
                refuse()
                return
            raw_target = _node_text(targets[0])
            if grouped and raw_target.startswith("\\"):
                refuse()
                return
            parts = prefix + _parts(raw_target)
            alias = _node_text(alias_node) if alias_node is not None else (parts[-1] if parts else "")
            target = ".".join(parts)
            key = alias.casefold()
            if (not parts or len(parts) > 31 or any(not part.isidentifier() for part in parts)
                    or not alias.isidentifier() or len(alias) > 256 or len(target) > 1024
                    or key in aliases or key in pending):
                refuse()
                return
            pending[key] = {"target": target, "end_byte": node.end_byte}
        imports.setdefault("php_namespace_aliases", {}).update(pending)

    def walk(node: Any, current: dict, caller: str | None) -> None:
        typ = node.type
        if typ in _VALUE_BINDINGS[language]:
            name_node = _name_node(node, language)
            binding = _node_text(name_node) if name_node is not None else (_node_text(node).lstrip("$") if typ == "variable_name" else "")
            if binding and binding.isidentifier():
                bound_names[current["id"]].add(binding)
        if typ == "structured_binding_declarator":
            current["lookup_complete"] = False
            current.setdefault("lookup_reasons", []).append("unmodelled_binding_pattern")
        if language == "php" and typ == "namespace_use_declaration":
            capture_php_namespace_import(node, current)
            capture_php_function_import(node, current)
        if language in ("cpp", "csharp"):
            from .qualified_aliases import capture_qualified_alias
            capture_qualified_alias(node, language, current,
                                    identity_valid=bool(current.get("identity_complete")) and not node.has_error)
        if typ in _IMPORTS:
            # Capture the actual lexical extent of unsupported lookup effects.
            current["lookup_complete"] = False
            current.setdefault("lookup_reasons", []).append("unmodelled_import")
        if typ in _NAMESPACES:
            name = _node_text(node.child_by_field_name("name"))
            segments = _parts(name)
            anonymous = not segments
            if anonymous:
                segments = ["<anonymous>"]
            inner = scope("namespace", node.start_byte, node.end_byte, current,
                          current["segments"] + segments,
                          current["lookup_complete"] and not node.has_error)
            inner["linkage"] = "internal" if anonymous else "external"
            body = node.child_by_field_name("body")
            if body is not None:
                walk_children(body, inner, caller)
            return
        is_function = typ in _FUNCTIONS[language]
        is_class = typ in _CLASSES[language]
        if is_function or is_class:
            name_node = _name_node(node, language)
            name = _node_text(name_node)
            parts = _parts(name)
            complete = current["lookup_complete"] and not node.has_error and bool(parts)
            if not parts:
                parts = [f"<unnamed@{node.start_byte}>"]
            # Qualified Ruby reopening does not introduce the same lexical
            # nesting as nested module/class statements. Keep its physical name
            # while refusing inherited lexical-constant lookup assumptions.
            if language == "ruby" and (len(parts) > 1 or typ in {"singleton_method", "singleton_class"}):
                complete = False
            if language == "cpp" and templated(node):
                complete = False
            inherited = is_class and any(c.type in {"base_class_clause", "base_list", "superclass", "base_clause", "class_interface_clause"}
                                         for c in node.named_children)
            if inherited:
                complete = False
            if caller is not None:
                complete = False
            absolute = name.startswith(("::", "\\"))
            qualified = parts if absolute else current["segments"] + parts
            kind = "function" if is_function else "class"
            definition_id = identity("definition:" + kind, node.start_byte, node.end_byte)
            body = node.child_by_field_name("body")
            header_end = body.start_byte if body is not None else node.end_byte
            # Read modifier tokens from the AST rather than splitting source:
            # comments may legally separate `virtual` from the return type.
            header_words: set[str] = set()
            header_nodes = [node]
            while header_nodes:
                header_node = header_nodes.pop()
                if header_node.start_byte >= header_end:
                    continue
                if not header_node.children:
                    header_words.add(_node_text(header_node))
                else:
                    header_nodes.extend(header_node.children)
            dispatch = ("virtual" if header_words & {"virtual", "override", "abstract"}
                        or current.get("interface") else
                        "private-direct" if language == "csharp" and "private" in header_words else "direct")
            record = {"id": definition_id, "name": parts[-1], "kind": kind,
                      "scope_id": current["id"], "start_byte": node.start_byte,
                      "end_byte": node.end_byte, "line_start": node.start_point[0] + 1,
                      "line_end": node.end_point[0] + 1,
                      "qualified_name": ".".join(qualified), "lookup_complete": complete,
                      "dispatch": dispatch,
                      "identity_complete": current["identity_complete"] and not node.has_error
                          and bool(name) and not (language == "ruby" and (len(parts) > 1 or typ in {"singleton_method", "singleton_class"})),
                      "owner_definition_id": caller or current.get("owner_definition_id"),
                      "linkage": "internal" if any(s == "<anonymous>" for s in qualified) else "external"}
            definitions.append(record)
            inner = scope(kind, node.start_byte, node.end_byte, current, qualified,
                          complete, definition_id)
            inner["identity_complete"] = record["identity_complete"]
            if inherited:
                inner.setdefault("lookup_reasons", []).append("unmodelled_inheritance")
            inner["interface"] = typ == "interface_declaration"
            walk_children(node, inner, definition_id if is_function else caller)
            return
        if typ in _CALLS[language]:
            function = node.child_by_field_name("function") or node.child_by_field_name("name")
            call_complete = current["lookup_complete"] and not node.has_error
            if language == "php" and _node_text(function).startswith("$"):
                call_complete = False
            if language == "ruby":
                # Lexical definition proximity does not establish the runtime
                # receiver's method lookup (mixins and reopening remain dynamic).
                call_complete = False
            if language == "cpp":
                arguments = node.child_by_field_name("arguments")
                if templated(node) or (arguments is not None and arguments.named_children
                                       and (function is None or function.type != "qualified_identifier")):
                    # Argument-dependent lookup needs type information we do not
                    # capture. A single lexical candidate is not sufficient.
                    call_complete = False
                if function is not None and function.type in {"template_function", "template_method"}:
                    call_complete = False
            lookup_mode = ("qualified" if language == "cpp" and function is not None
                           and function.type == "qualified_identifier" else "lexical")
            if (language == "php" and typ == "function_call_expression"
                    and function is not None and function.type == "qualified_name"
                    and not _node_text(function).startswith(("\\", "namespace\\"))):
                lookup_mode = "php-qualified-function"
            if (language == "csharp" and function is not None
                    and function.type == "member_access_expression"
                    and all(part.isidentifier() for part in _node_text(function).split("."))):
                lookup_mode = "csharp-qualified"
            calls.append({"start_byte": node.start_byte, "end_byte": node.end_byte,
                          "line": node.start_point[0] + 1,
                          "caller_definition_id": caller, "scope_id": current["id"],
                          "lookup_complete": call_complete,
                          "absolute": _node_text(function).startswith(("::", "\\")),
                          "lookup_mode": lookup_mode})
        walk_children(node, current, caller)

    walk_children(root_node, root, None)
    # Imports encountered after declarations still apply to the lexical region.
    by_id = {s["id"]: s for s in scopes}
    # C++ namespace members and using declarations persist across reopenings.
    # PHP/C# using directives instead belong to their lexical declaration part.
    imported_namespaces = {tuple(s["segments"]) for s in scopes
                           if language == "cpp" and s["kind"] == "namespace"
                           and "unmodelled_import" in s.get("lookup_reasons", [])}
    for lexical_scope in scopes:
        if lexical_scope["kind"] == "namespace" and tuple(lexical_scope["segments"]) in imported_namespaces:
            lexical_scope["lookup_complete"] = False
            if "unmodelled_import" not in lexical_scope.get("lookup_reasons", []):
                lexical_scope.setdefault("lookup_reasons", []).append("unmodelled_import")
        lexical_scope["value_bindings"] = sorted(bound_names[lexical_scope["id"]])
        parent = by_id.get(lexical_scope["parent_id"])
        if parent is not None:
            lexical_scope["lookup_complete"] &= parent["lookup_complete"]
    for record in [*definitions, *calls]:
        record["lookup_complete"] &= by_id[record["scope_id"]]["lookup_complete"]
    result["lookup_complete"] = all(record["lookup_complete"]
                                    for record in [*scopes, *definitions, *calls])
    return result
