"""Bounded syntactic Python callable-alias observations, never call authority."""
from __future__ import annotations

import ast
from collections.abc import Iterator
from dataclasses import dataclass


FUNCTION_ALIAS_CAP = 128
FUNCTION_ALIAS_NAME_CAP = 256
FUNCTION_ALIAS_NODE_CAP = 65_536
_REFLECTIVE_MUTATORS = frozenset({
    "exec", "eval", "globals", "locals", "vars", "setattr", "delattr", "__import__",
})


@dataclass(frozen=True)
class FunctionAliasFacts:
    aliases: dict[str, str]
    opaque_names: frozenset[str]
    incomplete: bool = False


def _target_names(target: ast.AST) -> set[str]:
    names: set[str] = set()
    stack = [target]
    visited = 0
    while stack and visited < FUNCTION_ALIAS_NODE_CAP:
        item = stack.pop()
        visited += 1
        if isinstance(item, ast.Name):
            names.add(item.id)
        elif isinstance(item, (ast.List, ast.Tuple)):
            # The full outer walk records incompleteness when a target itself
            # exceeds the node budget; do not recurse or allocate its full tail.
            room = FUNCTION_ALIAS_NODE_CAP - visited - len(stack)
            stack.extend(item.elts[:max(0, room)])
        elif isinstance(item, ast.Starred):
            stack.append(item.value)
    return names


def collect_function_aliases(tree: ast.Module) -> FunctionAliasFacts:
    """Find closed one-hop aliases to earlier functions or explicit imports.

    Refusals retain assigned-name call opacity. The admitted map is a bounded
    positive candidate observation only: neither it nor its absence describes
    general Python value flow or runtime mutation.
    """
    nodes: list[ast.AST] = []
    parents: dict[int, ast.AST] = {}
    opaque: set[str] = set()
    stack: list[Iterator[ast.AST]] = [iter((tree,))]
    while stack:
        node = next(stack[-1], None)
        if node is None:
            stack.pop()
            continue
        if len(nodes) >= FUNCTION_ALIAS_NODE_CAP:
            return FunctionAliasFacts({}, frozenset(opaque), True)
        nodes.append(node)
        if isinstance(node, ast.Assign):
            for target in node.targets:
                opaque.update(_target_names(target))
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr, ast.AugAssign)):
            opaque.update(_target_names(node.target))

        def children(parent: ast.AST = node):
            for child in ast.iter_child_nodes(parent):
                parents[id(child)] = parent
                yield child
        stack.append(children())

    definitions: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    assignments: dict[str, list[ast.Assign | ast.AnnAssign]] = {}
    imports: dict[str, list[tuple[ast.ImportFrom, ast.alias]]] = {}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            for imported in node.names:
                if imported.name != "*":
                    imports.setdefault(imported.asname or imported.name, []).append((node, imported))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            definitions.setdefault(node.name, []).append(node)
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Name)):
            assignments.setdefault(node.targets[0].id, []).append(node)
        elif (isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
              and isinstance(node.value, ast.Name)):
            assignments.setdefault(node.target.id, []).append(node)
    if len(assignments) > FUNCTION_ALIAS_CAP:
        return FunctionAliasFacts({}, frozenset(opaque), True)
    candidates: dict[str, tuple[str, ast.Assign | ast.AnnAssign]] = {}
    admitted_import_nodes: dict[str, ast.alias] = {}
    wildcard = any(isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names)
                   for node in nodes)
    for alias, declarations in assignments.items():
        if len(declarations) != 1:
            continue
        declaration = declarations[0]
        if not isinstance(declaration.value, ast.Name):
            continue
        target = declaration.value.id
        functions = definitions.get(target, [])
        imported = imports.get(target, [])
        local_function = len(functions) == 1 and functions[0].lineno < declaration.lineno
        imported_function = (not functions and not wildcard and len(imported) == 1
                             and imported[0][0].lineno < declaration.lineno)
        if (len(alias) <= FUNCTION_ALIAS_NAME_CAP and len(target) <= FUNCTION_ALIAS_NAME_CAP
                and alias != target and (local_function or imported_function)):
            candidates[alias] = (target, declaration)
            if imported_function:
                admitted_import_nodes[target] = imported[0][1]
    if not candidates:
        return FunctionAliasFacts({}, frozenset(opaque))

    targets = {target for target, _declaration in candidates.values()}
    watched = set(candidates) | targets
    refused: set[str] = set()
    for node in nodes:
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id in _REFLECTIVE_MUTATORS):
            return FunctionAliasFacts({}, frozenset(opaque))
        if isinstance(node, ast.Name) and node.id in watched:
            parent = parents.get(id(node))
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                allowed = (node.id in candidates and parent is candidates[node.id][1]
                           and ((isinstance(parent, ast.Assign) and parent.targets == [node])
                                or isinstance(parent, ast.AnnAssign) and parent.target is node))
                if not allowed:
                    refused.add(node.id)
            elif node.id in candidates:
                declaration = candidates[node.id][1]
                if not (isinstance(parent, ast.Call) and parent.func is node
                        and node.lineno > (declaration.end_lineno or declaration.lineno)):
                    refused.add(node.id)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name in watched:
            permitted = definitions.get(node.name, [])
            if node.name in candidates or len(permitted) != 1 or permitted[0] is not node:
                refused.add(node.name)
        elif isinstance(node, ast.arg) and node.arg in watched:
            refused.add(node.arg)
        elif isinstance(node, ast.alias):
            bound = node.asname or node.name.split(".")[0]
            if admitted_import_nodes.get(bound) is not node:
                refused.add(bound)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            refused.update(node.names)
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
            refused.add(node.attr)
        elif (isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del))
              and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str)):
            refused.add(node.slice.value)
    return FunctionAliasFacts({alias: target for alias, (target, _declaration) in candidates.items()
                               if alias not in refused and target not in refused}, frozenset(opaque))
