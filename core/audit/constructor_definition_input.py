"""Source-checked caller context for ordinary Python class construction.

This adapter supplies positive context only. Unsupported construction or
missing source means unknown, never absence, verification or entry-point proof.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from core.paths import confine
from core.source.contained import read_contained_bytes
from .refutation_source import SourceIdentity, capture_source_identity
from .python_definition_effects import binds_name as _bound_name, closed_definition_scope

_MAX_BYTES = 512 * 1024
_MAX_CALLERS = 10
_REFLECTIVE_BINDING = {"exec", "eval", "globals", "locals", "vars", "setattr", "delattr"}


@dataclass(frozen=True)
class _Source:
    file: str
    tree: ast.Module
    identity: SourceIdentity
    text: str


def _read(root: Path, file: str) -> _Source | None:
    full = confine(root, file)
    if full is None:
        return None
    try:
        if full.stat().st_size > _MAX_BYTES:
            return None
        before = capture_source_identity(root, file)
        got = read_contained_bytes(root, full, _MAX_BYTES)
        if before is None or got is None or got[1]:
            return None
        raw = got[0]
        if sha256(raw).hexdigest() != before.sha256:
            return None
        text = raw.decode("utf-8")
        if "\r" in text.replace("\r\n", ""):
            return None
        tree = ast.parse(text)
        # Parsing alone accepts some invalid symbol-table forms. Compilation
        # checks those constraints without executing imports or target code.
        compile(tree, file, "exec", dont_inherit=True)
        if capture_source_identity(root, file) != before:
            return None
        return _Source(file, tree, before, text)
    except (OSError, ValueError, UnicodeError, SyntaxError, RecursionError):
        return None



def _dynamic_binding(tree: ast.AST) -> bool:
    return any(
        isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _REFLECTIVE_BINDING
        or isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names)
        for node in ast.walk(tree)
    )



def _class_value_escapes(tree: ast.Module, name: str) -> bool:
    # Class objects passed/stored/returned as values can be mutated through
    # aliases. Keep this adapter to direct construction and inert type syntax.
    allowed_annotations = set()  # type: set[ast.AST]
    future_annotations = any(isinstance(node, ast.ImportFrom) and node.module == "__future__"
                             and any(alias.name == "annotations" for alias in node.names)
                             for node in tree.body)
    for node in ast.walk(tree):
        annotations = ([node.returns] if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                       else [node.annotation] if isinstance(node, (ast.arg, ast.AnnAssign)) else [])
        for annotation in annotations:
            if annotation is not None and (future_annotations or isinstance(annotation, ast.Name)):
                allowed_annotations.update(ast.walk(annotation))
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Name) or not isinstance(node.ctx, ast.Load) or node.id != name:
            continue
        parent = parents.get(node)
        if node in allowed_annotations or isinstance(parent, ast.Call) and parent.func is node:
            continue
        return True
    return False



def _ordinary_class(source: _Source, line: int) -> tuple[ast.ClassDef, ast.FunctionDef] | None:
    matches = [(cls, fn) for cls in source.tree.body if isinstance(cls, ast.ClassDef)
               for fn in cls.body if isinstance(fn, ast.FunctionDef)
               and fn.name == "__init__" and fn.lineno == line]
    if len(matches) != 1:
        return None
    cls, init = matches[0]
    if (cls.bases or cls.keywords or cls.decorator_list or init.decorator_list
            or not closed_definition_scope(source.tree)):
        return None
    if len([node for node in ast.walk(source.tree) if _bound_name(node, cls.name)]) != 1:
        return None
    if _dynamic_binding(source.tree) or _class_value_escapes(source.tree, cls.name):
        return None
    if sum(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "__init__"
           for node in cls.body) != 1:
        return None
    if any(_bound_name(node, "__new__") or
           (node is not init and any(_bound_name(node, name)
                                    for name in ("__init__", "__call__", "__metaclass__")))
           for node in ast.walk(cls)):
        return None
    if any(isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del))
           and isinstance(node.value, ast.Name) and node.value.id == cls.name
           for node in ast.walk(source.tree)):
        return None
    return cls, init



@dataclass(frozen=True)
class ConstructorDefinitionInput:
    """Measured declaration only, not runtime dispatch/caller/proof authority.

    Exact source reader below is called by the original primary input producer;
    caller-supplied fields or decoded copies are never consulted for issuance.
    """
    root: Path
    file: str
    line: int
    class_name: str
    source_identity: SourceIdentity

    def matches(self, ctx, root):
        # Pure association check; original primary receipt separately measures
        # current source outside semantic owner locks.
        return (type(ctx) is dict and Path(root) == self.root
            and (ctx.get("file"),ctx.get("function"),ctx.get("line_start"))
                == (self.file,"__init__",self.line))

    def current(self, ctx, root):
        return (self.matches(ctx,root)
            and capture_source_identity(self.root,self.file)==self.source_identity)


def capture_constructor_definition(root, file, line):
    """Actual source read, original ordinary-definition guards, no caller rows.

    Imports/ABI/build/runtime effects are not attested. This is positive
    declaration context under ordinary Python source semantics only. It never
    claims initializer execution, absence of callers, reachability or proof.
    """
    if (type(file) is not str or not file.endswith(".py")
            or type(line) is not int or line<1):
        return None
    root=Path(root).resolve()
    source=_read(root,file)
    ordinary=_ordinary_class(source,line) if source is not None else None
    if ordinary is None or capture_source_identity(root,file)!=source.identity:
        return None
    cls,_=ordinary
    return ConstructorDefinitionInput(root,file,line,cls.name,source.identity)


@dataclass(frozen=True)
class ConstructorMethodInput:
    """Lexical method declaration; no constructor dispatch or caller authority."""
    root: Path
    file: str
    line: int
    qualified_name: str
    source_identity: SourceIdentity

    def matches(self, ctx, root):
        return (type(ctx) is dict and Path(root) == self.root
            and (ctx.get("file"), ctx.get("function"), ctx.get("line_start"),
                 ctx.get("function_qualified"))
                == (self.file, "__init__", self.line, self.qualified_name))

    def current(self, ctx, root):
        return (self.matches(ctx, root)
            and capture_source_identity(self.root, self.file) == self.source_identity)


def capture_constructor_method(root, file, line, *, qualified_name=None):
    """Measure a unique lexical method, without inferring class construction.

    Bases, decorators and module effects do not establish runtime dispatch.
    This receipt admits only review of the declaration's measured source.
    Duplicate class/method bindings and supplied mismatching names stay unknown.
    """
    if (type(file) is not str or not file.endswith(".py")
            or type(line) is not int or line < 1):
        return None
    if qualified_name is not None and type(qualified_name) is not str:
        return None
    root = Path(root).resolve()
    source = _read(root, file)
    if source is None:
        return None
    matches = [(cls, fn) for cls in source.tree.body if isinstance(cls, ast.ClassDef)
               for fn in cls.body if isinstance(fn, ast.FunctionDef)
               and fn.name == "__init__" and fn.lineno == line]
    if len(matches) != 1:
        return None
    cls, fn = matches[0]
    if (sum(isinstance(node, ast.ClassDef) and node.name == cls.name
            for node in source.tree.body) != 1
            or sum(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                   and node.name == fn.name for node in cls.body) != 1):
        return None
    measured_name = cls.name + "." + fn.name
    if qualified_name is not None and qualified_name != measured_name:
        return None
    if capture_source_identity(root, file) != source.identity:
        return None
    return ConstructorMethodInput(root, file, line, measured_name, source.identity)
