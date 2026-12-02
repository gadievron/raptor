"""Closed explicit Python definition forms, not runtime import/entry proof.

Used only to refuse unmodeled namespace effects. This does not execute target
code, resolve arbitrary import hooks, or grant verification/absence authority.
"""
import ast
import copy
from typing import cast as _type_cast


def binds_name(node: ast.AST, name: str) -> bool:
    return (
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == name
        or isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)) and node.id == name
        or isinstance(node, ast.arg) and node.arg == name
        or isinstance(node, ast.alias) and (node.asname or node.name.split(".")[0]) == name
        or isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name == name
        or isinstance(node, ast.MatchMapping) and node.rest == name
    )



def _typing_declaration_projection(tree: ast.Module) -> ast.Module:
    """Waive only closed TypeVar declaration effects under ordinary stdlib use.

    This is source binding evidence, not runtime import-integrity evidence.
    Targets remain intact so namespace/property binding vetoes still apply.
    """
    imports = [node for node in tree.body
               if isinstance(node, ast.ImportFrom) and node.level == 0
               and node.module == "typing"
               and any(alias.name == "TypeVar" and alias.asname is None
                       for alias in node.names)]
    if len(imports) != 1:
        return tree
    binding = next(alias for alias in imports[0].names if alias.name == "TypeVar")
    if any(binds_name(node, "TypeVar") and node is not binding for node in ast.walk(tree)):
        return tree
    if any(isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names)
           for node in ast.walk(tree)):
        return tree
    declarations = set()
    imported = False
    for node in tree.body:
        if node is imports[0]:
            imported = True
        if not imported or not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target, call = node.targets[0], node.value
        if (isinstance(target, ast.Name) and isinstance(call, ast.Call)
                and isinstance(call.func, ast.Name) and call.func.id == "TypeVar"
                and len(call.args) == 1 and isinstance(call.args[0], ast.Constant)
                and type(call.args[0].value) is str and call.args[0].value == target.id
                and (not call.keywords or (len(call.keywords) == 1
                    and call.keywords[0].arg == "covariant"
                    and isinstance(call.keywords[0].value, ast.Constant)
                    and call.keywords[0].value.value is True))):
            declarations.add(id(node))
    if not declarations:
        return tree
    # Copy only the module and recognized statements. Never mutate the AST used
    # for consumer identity, field extraction or source spans.
    result = copy.copy(tree)
    result.body = []
    for node in tree.body:
        if id(node) in declarations:
            node = copy.copy(_type_cast("ast.Assign", node))
            node.value = ast.copy_location(ast.Constant(value=None), node.value)
        result.body.append(node)
    return result


def closed_definition_scope(tree: ast.Module, *, typing_declarations: bool = False) -> bool:
    """Model only closed explicit definition forms; never run target code."""
    if type(tree) is not ast.Module:
        return False
    if typing_declarations:
        tree = _typing_declaration_projection(tree)
    future = any(isinstance(node, ast.ImportFrom) and node.module == "__future__"
                 and any(alias.name == "annotations" for alias in node.names)
                 for node in tree.body)
    if any(binds_name(node, name) for node in ast.walk(tree)
           for name in ("__builtins__", "__annotations__")):
        return False
    property_unknown = any(binds_name(node, "property") for node in ast.walk(tree))

    def literal(value):
        try:
            ast.literal_eval(value)
            return True
        except (ValueError, TypeError, SyntaxError, RecursionError):
            return False

    def expression(value):
        # A plain name is a lookup, not unpacking, hashing or a call. All other
        # forms must be literals; displays/expansions of unknown values refuse.
        return isinstance(value, ast.Name) or literal(value)

    def target(value):
        if isinstance(value, ast.Name):
            return True
        return isinstance(value, (ast.Tuple, ast.List)) and all(target(item) for item in value.elts)

    def statement(node, *, class_body=False):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            return not class_body and not (
                isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names))
        if isinstance(node, ast.Pass):
            return True
        if isinstance(node, ast.Expr):
            return isinstance(node.value, ast.Constant)
        if isinstance(node, ast.Assign):
            if not all(target(item) for item in node.targets):
                return False
            if isinstance(node.value, ast.Name):
                return not class_body and all(isinstance(item, ast.Name) for item in node.targets)
            return literal(node.value)
        if isinstance(node, ast.AnnAssign):
            # Without an RHS Python still evaluates non-name targets and
            # annotation storage. Explicit custom annotation maps refused above.
            return (isinstance(node.target, ast.Name)
                    and (future or isinstance(node.annotation, (ast.Name, ast.Constant)))
                    and (node.value is None or (
                        literal(node.value) if class_body else expression(node.value))))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if getattr(node, "type_params", ()):
                return False
            if node.decorator_list and (property_unknown or len(node.decorator_list) != 1
                    or not isinstance(node.decorator_list[0], ast.Name)
                    or node.decorator_list[0].id != "property"):
                return False
            if any(value is not None and not expression(value)
                   for value in (*node.args.defaults, *node.args.kw_defaults)):
                return False
            args = (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs,
                    *([node.args.vararg] if node.args.vararg is not None else []),
                    *([node.args.kwarg] if node.args.kwarg is not None else []))
            return future or all(value is None or isinstance(value, (ast.Name, ast.Constant))
                                 for value in (node.returns, *(arg.annotation for arg in args)))
        if isinstance(node, ast.ClassDef):
            return (not node.bases and not node.keywords and not node.decorator_list
                    and not getattr(node, "type_params", ())
                    and all(statement(item, class_body=True) for item in node.body))
        return False

    return all(statement(node) for node in tree.body)

