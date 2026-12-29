"""Language-aware code item extraction.

Extracts functions, globals, macros, and classes from source files.
AST-based for Python, tree-sitter when available, regex fallback.

Security metadata (decorators, annotations, visibility, types) is captured
in FunctionMetadata.
"""

import ast
import unicodedata
import bisect
import logging
import re
import hashlib
import warnings
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from typing import Any, ClassVar
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import TypedDict
    from tree_sitter import Node

    class _ExtractionQuality(TypedDict):
        backend: str
        parse_errors: bool
        failed_phases: list[str]

from core.inventory import _ts_cache
from core.inventory._go_names import declaration_header_current
from core.source.lines import split_lines

logger = logging.getLogger(__name__)


# Item kinds — what type of code construct this represents
KIND_FUNCTION = "function"
KIND_GLOBAL = "global"
KIND_MACRO = "macro"
KIND_CLASS = "class"
KIND_TOP_LEVEL = "top_level"        # module-scope executable code (runs at import)
KIND_INTERSTITIAL = "interstitial"  # residue not yet classified — trends to glue
                                    # (whitespace/braces/comments) as kinds fill in
KIND_DECLARATION = "declaration"    # file-scope pure/extern declaration — no code
                                    # runs; kept for coverage bookkeeping, not
                                    # reviewable by default
KIND_CONSTANT_MACRO = "constant_macro"  # object-like macro whose body is a single
                                        # literal/identifier — inert data, not
                                        # reviewable by default


@dataclass
class CodeItem:
    """A code construct in the inventory (function, global, macro, class).

    Base class for all inventory items. FunctionInfo inherits from this
    for backwards compatibility with code that expects function-specific fields.
    """
    name: str
    kind: str = KIND_FUNCTION
    line_start: int = 0
    line_end: int | None = None
    checked_by: list[str] = field(default_factory=list)
    qualified_name: str = field(default="", kw_only=True)
    definition_id: str = field(default="", kw_only=True)
    start_byte: int | None = field(default=None, kw_only=True)
    end_byte: int | None = field(default=None, kw_only=True)
    declaration_role: str = field(default="", kw_only=True)
    scope: str = field(default="", kw_only=True)

    def to_dict(self) -> dict:
        """Serialise for checklist.json."""
        result = {
            "name": self.name,
            "kind": self.kind,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "checked_by": list(self.checked_by),
        }
        if self.definition_id:
            result.update({"definition_id": self.definition_id, "qualified_name": self.qualified_name,
                           "start_byte": self.start_byte, "end_byte": self.end_byte})
        if self.declaration_role:
            result["declaration_role"] = self.declaration_role
        if self.scope:
            result["scope"] = self.scope
        return result

    @classmethod
    def from_dict(cls, d: dict) -> "CodeItem":
        """Deserialise from checklist.json."""
        kind = d.get("kind", KIND_FUNCTION)
        # If it has function-specific fields, return a FunctionInfo
        if kind == KIND_FUNCTION or "signature" in d or "metadata" in d:
            return FunctionInfo.from_dict(d)
        return cls(
            name=d.get("name", ""),
            kind=kind,
            line_start=d.get("line_start", 0),
            line_end=d.get("line_end"),
            checked_by=d.get("checked_by", []),
            definition_id=d.get("definition_id") or "",
            qualified_name=d.get("qualified_name") or "",
            start_byte=d.get("start_byte"), end_byte=d.get("end_byte"),
            declaration_role=d.get("declaration_role", ""),
            scope=d.get("scope", ""),
        )


@dataclass
class FunctionMetadata:
    """Security-relevant metadata extracted from function definitions.

    Language-agnostic — same fields for all languages, language-specific values.
    """
    class_name: str | None = None
    visibility: str | None = None      # public/private/protected/static/exported/extern
    attributes: list[str] = field(default_factory=list)  # decorators AND annotations
    return_type: str | None = None
    parameters: list[tuple[str, str | None]] = field(default_factory=list)
    # Annotations on the ENCLOSING class (Java only): a method carries its
    # class's stereotype annotations (@Service / @Component / …) so reachability
    # can treat public methods of a container-managed bean as framework entries.
    class_attributes: list[str] = field(default_factory=list)


@dataclass
class FunctionInfo(CodeItem):
    """A function or method in the inventory.

    Inherits from CodeItem. Adds signature and metadata fields.
    kind is always KIND_FUNCTION.
    """
    signature: str | None = None
    metadata: FunctionMetadata | None = None
    # Source display observations never supply declaration/class authority.
    display_context: dict[str, str] = field(default_factory=dict, kw_only=True)

    @staticmethod
    def _display_context(raw: object) -> dict[str, str]:
        if not isinstance(raw, dict):
            return {}
        return {key: value for key in ("objc_selector", "objc_method_kind", "objc_container")
                if isinstance((value := raw.get(key)), str) and len(value) <= 512}

    def to_dict(self) -> dict:
        """Serialise for checklist.json, including additive declaration identity."""
        d = super().to_dict()
        d["signature"] = self.signature
        display = self._display_context(self.display_context)
        if display:
            d["display_context"] = display
        if self.metadata:
            d["metadata"] = asdict(self.metadata)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "FunctionInfo":
        """Deserialise from checklist.json."""
        metadata = None
        raw = d.get("metadata")
        if isinstance(raw, dict):
            # Convert parameter lists back to tuples
            params = raw.get("parameters", [])
            if params:
                raw["parameters"] = [tuple(p) for p in params]
            from dataclasses import fields as dc_fields
            valid = {f.name for f in dc_fields(FunctionMetadata)}
            metadata = FunctionMetadata(**{k: v for k, v in raw.items() if k in valid})
        return cls(
            name=d.get("name", ""),
            line_start=d.get("line_start", 0),
            line_end=d.get("line_end"),
            signature=d.get("signature"),
            checked_by=d.get("checked_by", []),
            definition_id=d.get("definition_id") or "",
            qualified_name=d.get("qualified_name") or "",
            start_byte=d.get("start_byte"), end_byte=d.get("end_byte"),
            metadata=metadata,
            display_context=cls._display_context(d.get("display_context")),
            scope=d.get("scope", ""),
            declaration_role=d.get("declaration_role", ""),
        )


def _use_physical_lines(content: str, items: list[CodeItem]) -> None:
    r"""Count lines as every reader of the inventory does: only ``\n`` ends one.

    Python also ends a line at a lone ``\r``, so its line numbers name other
    lines, or none, in a file that has any.
    """
    ends = re.findall(r"\r\n|\r|\n", content)
    if "\r" not in ends:
        return
    physical = [1]
    for end in ends:
        physical.append(physical[-1] + (end != "\r"))
    for item in items:
        item.line_start = physical[item.line_start - 1]
        if item.line_end:
            item.line_end = physical[item.line_end - 1]


class PythonExtractor:
    """Extract functions from Python files using AST.

    Captures metadata: decorators, class_name, parameters (with type
    annotations), return_type. Always available — uses stdlib ast.
    """

    worker_result: Any = None

    def extract(self, filepath: str, content: str) -> list[CodeItem]:
        self.worker_result = None
        # Mixed payload: FunctionInfo for defs/methods PLUS plain
        # CodeItem ``top_level`` units from _top_level_items — the
        # declared type is honest about both (FunctionInfo <: CodeItem).
        functions: list[CodeItem] = []
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(content.removeprefix("\ufeff"))
            self._walk(tree, functions, class_name=None)
            functions.extend(self._top_level_items(tree))
            functions.extend(self._global_items(tree))
        except SyntaxError as e:
            logger.warning("Failed to parse %s: %s", filepath, e)
            return list(self._regex_fallback(content))
        except (RecursionError, MemoryError):
            from .python_parse_worker import parse_captured_python
            self.worker_result = parse_captured_python(content)
            # This bounded channel carries definitions only. Globals/top-level
            # execution and absence remain incomplete even if its AST succeeds.
            functions = [FunctionInfo.from_dict(record) if record.get("kind") == KIND_FUNCTION
                         else CodeItem(name=record["name"], kind=KIND_CLASS,
                                       line_start=record["line_start"], line_end=record["line_end"])
                         for record in self.worker_result.definitions]
        _use_physical_lines(content, functions)
        return functions

    def _top_level_items(self, tree: ast.Module) -> list["CodeItem"]:
        """Module-scope executable statements that run at import — a bare
        expression statement containing a call (e.g. ``os.system(...)``,
        ``eval(...)``). Captured as ``top_level`` so it's a named, reviewable,
        reachability-eligible unit instead of anonymous interstitial.
        Assignments are globals; defs/classes/imports are their own kinds."""
        def has_call(node):
            stack = [node]
            while stack:
                current = stack.pop()
                if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                if isinstance(current, ast.Call):
                    return True
                if isinstance(current, ast.Lambda):
                    stack.extend(current.args.defaults)
                    stack.extend(default for default in current.args.kw_defaults
                                 if default is not None)
                elif isinstance(current, ast.GeneratorExp):
                    if current.generators:
                        stack.append(current.generators[0].iter)
                else:
                    stack.extend(ast.iter_child_nodes(current))
            return False

        statements = (ast.Expr, ast.If, ast.For, ast.AsyncFor, ast.While,
                      ast.With, ast.AsyncWith, ast.Try, ast.Match, ast.ClassDef)
        out = [CodeItem(name=f"top_level:{node.lineno}", kind=KIND_TOP_LEVEL,
                        line_start=node.lineno, line_end=node.end_lineno)
               for node in tree.body if isinstance(node, statements) and has_call(node)]
        return out

    @staticmethod
    def _global_items(tree):
        """Module/class bindings, including control blocks but never function locals."""
        result = []
        pending = [(node, "") for node in reversed(tree.body)]
        while pending:
            node, scope = pending.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            if isinstance(node, ast.ClassDef):
                owner = f"{scope}::{node.name}" if scope else node.name
                pending.extend((child, owner) for child in reversed(node.body))
                continue
            targets = node.targets if isinstance(node, ast.Assign) else (
                [node.target] if isinstance(node, ast.AnnAssign) else [])
            stack = list(reversed(targets))
            while stack:
                target = stack.pop()
                if isinstance(target, ast.Name):
                    result.append(CodeItem(name=target.id, kind=KIND_GLOBAL, scope=scope,
                                           line_start=node.lineno, line_end=node.end_lineno))
                elif isinstance(target, (ast.Tuple, ast.List)):
                    stack.extend(reversed(target.elts))
                elif isinstance(target, ast.Starred):
                    stack.append(target.value)
            pending.extend((child, scope) for child in reversed(list(ast.iter_child_nodes(node))))
        return result

    @staticmethod
    def _class_base_names(node: "ast.ClassDef") -> list[str]:
        """Simple base-class names of a ``class`` (``class V(a.b.APIView,
        Mixin)`` → ``["APIView", "Mixin"]``). Keyword bases (``metaclass=``)
        are in ``node.keywords``, not ``node.bases``, so they're skipped.
        Mirrors the tree-sitter extractor so the stdlib fallback records the
        same ``class_attributes`` (framework-base detection needs it)."""
        out: list[str] = []
        for b in node.bases:
            if isinstance(b, ast.Name):
                out.append(b.id)
            elif isinstance(b, ast.Attribute):
                out.append(b.attr)
        return out

    def _walk(self, node: ast.AST, functions: list[CodeItem],
              class_name: str | None,
              class_attributes: Sequence[str] = ()) -> None:
        """Walk AST collecting functions with metadata."""
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                self._walk(child, functions, class_name=child.name,
                           class_attributes=self._class_base_names(child))
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions.append(
                    self._extract_function(child, class_name, class_attributes))
                # A callable body does not define members of its enclosing
                # class. A nested ClassDef establishes its own owner below.
                self._walk(child, functions, class_name=None,
                           class_attributes=())
            else:
                # Descend into compound statements (if / try / with /
                # for / while / match) so functions nested inside them
                # are still captured. tree-sitter extraction already
                # does this; the stdlib fallback previously stopped at
                # the first non-class/def node, so functions inside
                # e.g. ``if False:`` guards, ``try/except`` import
                # fallbacks, or context managers were invisible to
                # inventory + reachability on tree-sitter-less
                # environments. class_name is preserved — these nodes
                # don't open a class scope. Only FunctionDef nodes are
                # collected, so recursing through expression children
                # is harmless (lambdas are ast.Lambda, not FunctionDef).
                self._walk(child, functions, class_name=class_name,
                           class_attributes=class_attributes)

    def _extract_function(self, node: ast.AST, class_name: str | None,
                          class_attributes: Sequence[str] = ()) -> FunctionInfo:
        """Extract a single function with full metadata."""
        arguments = node.args  # type: ignore[attr-defined]
        # Metadata keeps actual source names; only the written signature
        # carries positional-only / and keyword-only * kind boundaries.
        args = [*arguments.posonlyargs, *arguments.args]
        if arguments.vararg is not None:
            args.append(arguments.vararg)
        args.extend(arguments.kwonlyargs)
        if arguments.kwarg is not None:
            args.append(arguments.kwarg)

        def render(arg, prefix=""):
            result = prefix + arg.arg
            if arg.annotation:
                result += f": {ast.unparse(arg.annotation)}"
            return result

        arg_strs = [render(arg) for arg in arguments.posonlyargs]
        if arguments.posonlyargs:
            arg_strs.append("/")
        arg_strs.extend(render(arg) for arg in arguments.args)
        if arguments.vararg is not None:
            arg_strs.append(render(arguments.vararg, "*"))
        elif arguments.kwonlyargs:
            arg_strs.append("*")
        arg_strs.extend(render(arg) for arg in arguments.kwonlyargs)
        if arguments.kwarg is not None:
            arg_strs.append(render(arguments.kwarg, "**"))
        signature = f"def {node.name}({', '.join(arg_strs)})"  # type: ignore[attr-defined]
        if isinstance(node, ast.AsyncFunctionDef):
            signature = "async " + signature
        if node.returns:  # type: ignore[attr-defined]
            signature += f" -> {ast.unparse(node.returns)}"  # type: ignore[attr-defined]

        # Parameters as (name, type) tuples
        parameters = []
        for arg in args:
            type_str = ast.unparse(arg.annotation) if arg.annotation else None
            parameters.append((arg.arg, type_str))

        # Return type
        return_type = ast.unparse(node.returns) if node.returns else None  # type: ignore[attr-defined]

        # Decorators
        attributes = [ast.unparse(dec) for dec in node.decorator_list]  # type: ignore[attr-defined]

        return FunctionInfo(
            name=node.name,  # type: ignore[attr-defined]
            line_start=node.lineno,  # type: ignore[attr-defined]
            line_end=node.end_lineno if hasattr(node, 'end_lineno') else None,
            signature=signature,
            metadata=FunctionMetadata(
                class_name=class_name,
                attributes=attributes,
                return_type=return_type,
                parameters=parameters,
                class_attributes=list(class_attributes),
            ),
        )

    def _regex_fallback(self, content: str) -> list[FunctionInfo]:
        """Regex fallback for unparseable Python."""
        functions = []
        pattern = r'^(?:async\s+)?def\s+(\w+)\s*\('
        for i, line in enumerate(content.split('\n'), 1):  # line-model: byte-decoded inventory content; per-line matchers are prefix-anchored or strip()-normalised
            match = re.match(pattern, line.strip())
            if match:
                functions.append(FunctionInfo(
                    name=match.group(1),
                    line_start=i,
                ))
        return functions


class JavaScriptExtractor:
    """Extract functions from JavaScript/TypeScript files using regex.

    Metadata: visibility (export). Missing without tree-sitter: class methods,
    parameters, decorators. Class method detection needs brace-depth tracking.
    """

    PATTERNS: ClassVar[list[str]] = [
        r'(?:async\s+)?function\s+(\w+)\s*\(',
        r'(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?function\s*\(',
        r'(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?\([^)]{0,1000}\)\s*=>',
        r'^\s+(?:async\s+)?(\w+)\s*\([^)]*\)\s*\{',
        # ``(?:=>\s*)?`` gates the arrow with its trailing whitespace
        # (same language as ``\s*(?:=>)?\s*``): two bare ``\s*`` runs
        # around the optional arrow backtracked every split of a
        # whitespace run after ``)`` when no ``{`` follows.
        # The name is \b-pinned and the param span bounded: planted
        # heads inside an unbounded [^)] span re-scan the rest of the
        # line per head, and an unpinned \w+ re-reads the same word
        # from every offset.  Real (even minified) param lists sit
        # far inside 1000 chars; a mid-word start only fabricated a
        # name.
        r'\b(\w+)\s*:\s*(?:async\s+)?(?:function\s*)?\([^)]{0,1000}\)\s*(?:=>\s*)?\{',
    ]
    # Several patterns repeat `\s*` between optional tokens. On a long
    # whitespace-only run that fails the structural part, the engine
    # backtracks each `\s*` separately. Cap line length before applying
    # any of the JS patterns. Real JS is rarely linted to >120 chars;
    # 16 KB allows minified single-line modules through up to a
    # reasonable bound while refusing pathological input (a single
    # 100 MB minified bundle would otherwise sit in this loop).
    _MAX_JS_LINE = 16 * 1024
    _SINGLE_ARROW = re.compile(
        r'^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+'
        r'([A-Za-z_$][\w$]{0,255})[ \t]*=[ \t]*(?:async[ \t]+)?'
        r'[A-Za-z_$][\w$]{0,255}[ \t]*=>'
    )

    # Named generator declarations only: no assignments, object methods,
    # parameter defaults/destructuring, or TypeScript type syntax.
    _NAMED_GENERATOR = re.compile(
        r'^[ \t]*(?:export[ \t]+)?(?:async[ \t]+)?function[ \t]*\*[ \t]*'
        r'([A-Za-z_$][A-Za-z0-9_$]{0,127})[ \t]*\('
        r'([ \t]*(?:[A-Za-z_$][A-Za-z0-9_$]{0,127}[ \t]*+'
        r'(?:,[ \t]*[A-Za-z_$][A-Za-z0-9_$]{0,127}[ \t]*)*)?)'
        r'\)[ \t]*\{'
    )
    _GENERATOR_RESERVED = frozenset({
        "await", "break", "case", "catch", "class", "const", "continue",
        "debugger", "default", "delete", "do", "else", "enum", "export",
        "extends", "false", "finally", "for", "function", "if", "implements",
        "import", "in", "instanceof", "interface", "let", "new", "null",
        "package", "private", "protected", "public", "return", "static",
        "super", "switch", "this", "throw", "true", "try", "typeof", "var",
        "void", "while", "with", "yield",
    })

    _COMMENT_DECLARATION = re.compile(
        r'^[ \t]*+(?:(export)[ \t]++)?(?:async[ \t]++)?function[ \t]++'
        r'(?:\*[ \t]*+)?([A-Za-z_$][A-Za-z0-9_$]{0,127})[ \t]*+\('
        r'([ \t]*+(?:[A-Za-z_$][A-Za-z0-9_$]{0,127}[ \t]*+'
        r'(?:,[ \t]*+[A-Za-z_$][A-Za-z0-9_$]{0,127}[ \t]*+)*)?)'
        r'\)[ \t]*+\{'
    )

    @classmethod
    def _comment_declarations(cls, content: str) -> list[tuple[int, str, bool]]:
        """Optional closed comment-token layout, retaining physical rows.

        This is not a JS lexer. Quotes, templates, escapes, type/JSX angles
        and all noncomment slashes decline this route before new rows exist.
        The existing offset mask is used only for ASCII comments here.
        """
        if (len(content) > 65536 or any(ch in content for ch in "\"'`\\<>")
                or any(ch not in '\t\r\n' and not ' ' <= ch <= '~' for ch in content)):
            return []
        masked = _java_regex_code_mask(content)
        if masked is None or '/' in masked or any(
                line.lstrip(' \t').startswith('#') for line in split_lines(masked)):
            return []
        result = []
        for at, (raw, line) in enumerate(zip(split_lines(content), split_lines(masked)), 1):
            if len(line) > cls._MAX_JS_LINE:
                return []
            match = cls._COMMENT_DECLARATION.match(line)
            if match is None or '/*' not in raw[:match.end()]:
                continue
            name = match.group(2)
            params = [part.strip(' \t') for part in match.group(3).split(',')
                      if part.strip(' \t')]
            if (name in cls._GENERATOR_RESERVED or len(match.group(3)) > 1000
                    or len(params) > 32 or len(params) != len(set(params))
                    or any(part in cls._GENERATOR_RESERVED for part in params)
                    or raw[match.start(2):match.end(2)] != name):
                continue
            result.append((at, name, match.group(1) is not None))
        return result

    class _CodeEvents(list):
        """Existing events plus private start-of-line lexical admission."""

        def __init__(self):
            super().__init__()
            self.code_lines: set[int] = set()

    _REGEX_PREFIX = frozenset('=(:,;!&|?[~^{>%*/')

    @staticmethod
    def _find_end(lines: list[str], start: int) -> int | None:
        """Find the closing ``}`` for a function starting at *start* (0-based).

        Tracks brace depth while skipping string literals (``"``, ``'``,
        backtick), ``//`` line comments, ``/* */`` block comments, and
        regex literals (``/pattern/``).  Returns a 1-based line number
        or ``None`` when the end cannot be determined.

        Reference scanner: the production path answers every function
        from ONE lexical pass (:meth:`_scan_events` +
        :meth:`_fill_line_ends`, the CExtractor idiom) because calling
        this per header scans to EOF whenever braces never re-balance
        — quadratic on a crafted file of never-closing openers. Kept
        as the semantics oracle the event-stream path is
        differential-tested against.
        """
        depth = 0
        found_open = False
        in_string: str | None = None
        in_regex = False
        in_block_comment = False
        prev_significant = '='

        for i in range(start, len(lines)):
            line = lines[i]
            j = 0
            while j < len(line):
                ch = line[j]

                if in_block_comment:
                    if ch == '*' and j + 1 < len(line) and line[j + 1] == '/':
                        in_block_comment = False
                        j += 2
                        continue
                    j += 1
                    continue

                if in_regex:
                    if ch == '\\':
                        j += 2
                        continue
                    if ch == '/':
                        in_regex = False
                    j += 1
                    continue

                if in_string is not None:
                    if ch == '\\':
                        j += 2
                        continue
                    if ch == in_string:
                        in_string = None
                        prev_significant = ch
                    j += 1
                    continue

                if ch == '/' and j + 1 < len(line) and line[j + 1] == '*':
                    in_block_comment = True
                    j += 2
                    continue

                if ch == '/' and j + 1 < len(line) and line[j + 1] == '/':
                    break

                if ch in ('"', "'", '`'):
                    in_string = ch
                    j += 1
                    continue

                if (ch == '/' and j + 1 < len(line)
                        and prev_significant in JavaScriptExtractor._REGEX_PREFIX):
                    in_regex = True
                    j += 1
                    continue

                if ch == '{':
                    depth += 1
                    found_open = True
                elif ch == '}':
                    depth -= 1
                elif ch == ';' and not found_open:
                    # Statement ended before any `{`: a brace-less
                    # arrow function (`const add = (a, b) => a + b;`).
                    # Scanning on would adopt the NEXT function's
                    # braces and swallow it into this span.
                    return i + 1

                if found_open and depth <= 0:
                    return i + 1

                if not ch.isspace():
                    prev_significant = ch

                j += 1

        return None

    @staticmethod
    def _scan_events(lines: list[str]) -> list[tuple[int, int]]:
        """One lexical pass over the whole file: ordered ``(line_idx,
        delta)`` events for every ``{`` (+1), ``}`` (−1) and ``;`` (0)
        outside strings, template literals, comments and regex
        literals — the same skipping rules as :meth:`_find_end`,
        applied once instead of once per function."""
        events = JavaScriptExtractor._CodeEvents()
        in_string: str | None = None
        in_regex = False
        in_block_comment = False
        prev_significant = '='

        for i, line in enumerate(lines):
            if not (in_string is not None or in_regex or in_block_comment):
                events.code_lines.add(i)
            j = 0
            while j < len(line):
                ch = line[j]

                if in_block_comment:
                    if ch == '*' and j + 1 < len(line) and line[j + 1] == '/':
                        in_block_comment = False
                        j += 2
                        continue
                    j += 1
                    continue

                if in_regex:
                    if ch == '\\':
                        j += 2
                        continue
                    if ch == '/':
                        in_regex = False
                    j += 1
                    continue

                if in_string is not None:
                    if ch == '\\':
                        j += 2
                        continue
                    if ch == in_string:
                        in_string = None
                        prev_significant = ch
                    j += 1
                    continue

                if ch == '/' and j + 1 < len(line) and line[j + 1] == '*':
                    in_block_comment = True
                    j += 2
                    continue

                if ch == '/' and j + 1 < len(line) and line[j + 1] == '/':
                    break

                if ch in ('"', "'", '`'):
                    in_string = ch
                    j += 1
                    continue

                if (ch == '/' and j + 1 < len(line)
                        and prev_significant
                        in JavaScriptExtractor._REGEX_PREFIX):
                    in_regex = True
                    j += 1
                    continue

                if ch == '{':
                    events.append((i, 1))
                elif ch == '}':
                    events.append((i, -1))
                elif ch == ';':
                    events.append((i, 0))

                if not ch.isspace():
                    prev_significant = ch

                j += 1

        return events

    @classmethod
    def _fill_line_ends(
        cls, lines: list[str], functions: list[FunctionInfo], *, _events=None,
    ) -> None:
        """Post-pass: fill ``line_end`` for every function that lacks it.

        Linear, not per-function — the CExtractor._fill_line_ends
        idiom: calling :meth:`_find_end` per function scans to EOF
        whenever braces never re-balance, O(N²) on a crafted file of
        never-closing openers. Lex the file ONCE into brace/semicolon
        events, then answer each function from the event stream:

        * ``base`` — brace depth just before the function's first line;
        * ``q`` — the first open-brace event at/after the start line;
        * ``s`` — the first semicolon event at/after the start line:
          when it precedes ``q`` the statement ended before any ``{``
          (a brace-less arrow function) and the span ends there,
          matching the reference scanner's ``;``-before-open rule;
        * otherwise the end is ``q`` itself when preceding closers
          already put it at/below ``base``, else the first later event
          where depth returns to ``base`` (next-depth-below index via
          a monotonic stack over the ±1 brace events).

        Matches the per-function scanner on every input whose start
        line begins outside a string/comment/regex AND whose first
        significant character is not ``/`` (the global lex's carried
        previous-char state can read a leading ``/`` as division
        where the fresh-state scanner reads a regex literal —
        unreachable from extract(): every header pattern anchors on
        word characters, so no extracted function starts at ``/``).
        When the start line begins INSIDE a string/comment/regex
        (regex-extractor false positives only), the single global lex
        is the more faithful of the two.
        """
        todo = [
            f for f in functions
            if f.line_end is None and f.line_start > 0
        ]
        if not todo:
            return
        events = cls._scan_events(lines) if _events is None else _events
        m = len(events)
        if m == 0:
            return
        ev_line = [e[0] for e in events]
        depth_after: list[int] = []
        d = 0
        for _, delta in events:
            d += delta
            depth_after.append(d)
        # next_open[i] / next_semi[i]: first event index >= i whose
        # delta is +1 / 0.
        next_open: list[int | None] = [None] * m
        next_semi: list[int | None] = [None] * m
        no: int | None = None
        ns: int | None = None
        for i in range(m - 1, -1, -1):
            if events[i][1] == 1:
                no = i
            elif events[i][1] == 0:
                ns = i
            next_open[i] = no
            next_semi[i] = ns
        # next_below[i]: first brace event j > i with depth_after[j]
        # == depth_after[i] - 1 (±1 steps make this the first
        # crossing; semicolon events keep depth flat and never join
        # the stack).
        next_below: list[int | None] = [None] * m
        stack: list[int] = []
        for j in range(m):
            if events[j][1] == 0:
                continue
            while stack and depth_after[stack[-1]] - 1 == depth_after[j]:
                next_below[stack.pop()] = j
            stack.append(j)
        for func in todo:
            start0 = func.line_start - 1
            p = bisect.bisect_left(ev_line, start0)
            if p >= m:
                continue
            q = next_open[p]
            s = next_semi[p]
            if s is not None and (q is None or s < q):
                # Statement ended before any `{`: a brace-less arrow
                # function (`const add = (a, b) => a + b;`).
                func.line_end = ev_line[s] + 1
                continue
            if q is None:
                continue
            base = depth_after[p - 1] if p > 0 else 0
            end_idx: int | None = q
            while end_idx is not None and depth_after[end_idx] > base:
                end_idx = next_below[end_idx]
            if end_idx is not None:
                func.line_end = ev_line[end_idx] + 1

    def extract(self, _filepath: str, content: str) -> list[FunctionInfo]:
        functions = []
        seen = set()
        lines = content.split('\n')  # line-model: byte-decoded inventory content; per-line matchers are prefix-anchored or strip()-normalised

        # The existing event lexer does not model JSX/type-angle contexts.
        # Decline only this new capability for that coarse unsupported subset.
        single_arrow_subset = '<' not in content and all(
            len(line) <= self._MAX_JS_LINE for line in lines)
        generator_subset = single_arrow_subset and len(content) <= 64 * 1024 and "\\u" not in content
        generator_candidates = []
        single_candidates = []
        comment_candidates = self._comment_declarations(content)
        for i, line in enumerate(lines, 1):
            if len(line) > self._MAX_JS_LINE:
                continue
            stripped = line.lstrip()
            if stripped.startswith(('//', '/*')):
                continue
            if single_arrow_subset:
                single_arrow = self._SINGLE_ARROW.match(line)
                if single_arrow is not None:
                    single_candidates.append((i, single_arrow.group(1), stripped.startswith('export ')))
            if generator_subset:
                generator = self._NAMED_GENERATOR.match(line)
                if generator is not None:
                    name = generator.group(1)
                    params = [part.strip() for part in generator.group(2).split(',') if part.strip()]
                    if (name not in self._GENERATOR_RESERVED
                            and len(generator.group(2)) <= 1000
                            and len(params) == len(set(params))
                            and not any(part in self._GENERATOR_RESERVED for part in params)):
                        generator_candidates.append((i, name, stripped.startswith('export ')))
            for pattern in self.PATTERNS:
                match = re.search(pattern, line)
                if match:
                    name = match.group(1)
                    if name not in seen and name not in ('if', 'for', 'while', 'switch', 'catch'):
                        exported = stripped.startswith('export ')
                        functions.append(FunctionInfo(
                            name=name, line_start=i,
                            line_end=None,
                            metadata=FunctionMetadata(
                                visibility="exported" if exported else None,
                            ),
                        ))
                        seen.add(name)
                    break

        # Cheap bounded header discovery precedes the lexical pass. A file
        # with no admitted headers must not allocate events from rejected text.
        if not functions and not single_candidates and not generator_candidates and not comment_candidates:
            return functions
        events = self._scan_events(lines)
        code_lines: set[int] | frozenset[int] = getattr(events, 'code_lines', frozenset())
        by_line = {item.line_start: [item] for item in functions}
        # Legacy captures and their seen-name choices are authoritative;
        # adding this capability must not replace an inner/property function.
        for at, name, exported in single_candidates + generator_candidates + comment_candidates:
            if (at - 1 not in code_lines or name in seen
                    or name in ('if', 'for', 'while', 'switch', 'catch')):
                continue
            by_line.setdefault(at, []).append(FunctionInfo(
                name=name, line_start=at, line_end=None,
                metadata=FunctionMetadata(visibility="exported" if exported else None),
            ))
            seen.add(name)
        functions = [item for at in range(1, len(lines) + 1)
                     for item in by_line.get(at, ())]
        # Reuse the same lexical pass for existing span semantics.
        self._fill_line_ends(lines, functions, _events=events)
        return functions


class CExtractor:
    """Extract functions from C/C++ files using regex.

    Handles both ANSI C and K&R style function definitions.
    Metadata: visibility (static/extern), return_type. Missing without
    tree-sitter: parameters (would need regex capture group changes that
    risk breaking existing extraction).
    """

    # The declaration prefix is spelled as deterministic token+space
    # iterations (`(?:[\w*]+\s+)+`, with a pure-whitespace branch for
    # the two-plus-space indent case): the earlier `[\w\s\*]+\s+`
    # spelling overlapped its own continuation (both match space), so
    # a long word/space run without a following `{` or `(` backtracked
    # every split — `re.match` quadratic in line length (~1.6 s on one
    # 16 KB line; a generated dump of such lines stalled inventory for
    # minutes).  The token form accepts exactly the same lines with
    # the same name capture and scans them once.  The `_MAX_C_LINE`
    # cap stays as defense in depth: raising it admits longer
    # generated/minified lines at linear cost, lowering it starts
    # dropping legitimate long declarations.
    # Compile with `re.ASCII` so the `\w` captures match only ASCII
    # word chars. C identifiers are ASCII per the language spec; without
    # the flag, Python's `\w` admits Unicode word characters that would
    # be captured as the function name and surfaced into the inventory
    # under a homoglyph that visually matches a real ASCII identifier
    # — confusing greps and downstream cross-references.
    ANSI_PATTERN = \
        r'(?a)^(?:\s{2,}|\s*(?:[\w*]+\s+)+)(\w+)\s*\([^;]*\)\s*\{'
    ANSI_SPLIT_PATTERN = \
        r'(?a)^(?:\s{2,}|\s*(?:[\w*]+\s+)+)(\w+)\s*\([^;{]*\)\s*$'
    _MAX_C_LINE = 16 * 1024
    KNR_FUNCNAME = r'(?a)^(\w+)\s*\([\w\s,]*\)\s*$'
    FUNCNAME_OPEN_PAREN = r'(?a)^(\w+)\s*\([^)]*$'

    # Multi-line function-definition opener cases the single-line
    # patterns above miss (surfaced by source_intel E2E on curl,
    # openssl, and linux kernel):
    #
    #  1. Args span multiple lines:
    #       static CURLcode do_sendmsg(struct Curl_cfilter *cf,
    #                                  struct Curl_easy *data,
    #                                  ...)
    #       {
    #     ANSI_PATTERN needs `{` on the close-paren line; ANSI_SPLIT_PATTERN
    #     needs both args and close-paren on one line. Neither fires.
    #
    #  2. Pointer-return with no space between `*` and name:
    #       struct page *selinux_kernel_status_page(void)
    #     ANSI_PATTERN's `\s+(\w+)` requires whitespace before the name,
    #     which `*name` doesn't satisfy.
    #
    #  3. Combination of the above with split type + name:
    #       static char *
    #       minstrel_ht_stats_csv_dump(struct minstrel_ht_sta *mi,
    #                                  int i, char *p)
    #       {
    #     KNR_FUNCNAME's prev-line heuristic catches some split cases
    #     but bails when the args span multiple lines.
    #
    # MULTILINE_OPENER_PREFIX is a CHEAP trigger — matches any line
    # that starts with `<word>...<word> <name>(` (with possible
    # pointer sigils between type and name) OR starts with `<name>(`
    # alone (split-type case where type is on the previous line).
    # When triggered, the walker forward-joins lines until paren
    # balance, then validates with MULTILINE_OPENER_FULL.
    # Type-prefixed openers may indent slightly (function-like
    # macros in older code); name-only openers (split-type case)
    # MUST start at column 0 to avoid burning the 50-line walker on
    # every indented call site like `    printf("hi");`. C function
    # definitions live at top-level scope, so column-0 anchoring is
    # accurate.
    MULTILINE_OPENER_PREFIX = re.compile(
        r'(?a)^(?:'
        r'\s{0,4}(?:[A-Za-z_][A-Za-z_0-9]*[\s*&]+)+[A-Za-z_][A-Za-z_0-9]*\s*\('
        r'|'
        r'[A-Za-z_][A-Za-z_0-9]*\s*\('
        r')'
    )
    MULTILINE_OPENER_FULL = re.compile(
        r'(?a)^\s*(?:[A-Za-z_][A-Za-z_0-9]*[\s*&]+)*'
        r'(?P<name>[A-Za-z_][A-Za-z_0-9]*)\s*\([^;{]*?\)\s*\{?'
    )
    # Type-only previous line (for split type + name decls):
    # `static char *`, `struct page *`, `static __always_inline u64`.
    # Anchored: must start with a word, end without `(`, `)`, `;`, `:`.
    # The word repeat is subsumed by the following class
    # ([A-Za-z_0-9*&\s] is a superset) — the two adjacent repeats
    # overlapped on word chars, quadratic on an identifier run even
    # at the anchored match call. Same language.
    TYPE_ONLY_LINE = re.compile(
        r'(?a)^\s*[A-Za-z_][A-Za-z_0-9*&\s]*$'
    )

    C_TYPE_HINTS = frozenset({
        'void', 'int', 'char', 'short', 'long', 'float', 'double',
        'unsigned', 'signed', 'static', 'extern', 'inline',
        'register', 'const', 'volatile', 'struct', 'union', 'enum',
    })

    KEYWORDS = frozenset({
        'if', 'for', 'while', 'switch', 'return', 'sizeof', 'typeof',
        'case', 'default', 'goto', 'break', 'continue', 'do', 'else',
        # 'else' matters doubly: a bare `else` line otherwise passes
        # the K&R previous-line "looks like a return type" heuristic,
        # minting phantom functions out of multi-line calls under it
        # (`else` / `memset(buf,` / `0, len);`).
    })

    STORAGE_CLASSES = frozenset({'static', 'extern', 'inline'})

    # Reserved words that must never be recognised as a FUNCTION NAME.
    # The regex patterns capture "the last word before `(`" — on
    # declarator shapes where that paren is not the parameter list
    # (function-pointer returns: `static int (*lookup(...))(int)`),
    # the captured word is a TYPE, and real corpora minted inventory
    # identities named `int` / `void` / `char` whose brace-filled
    # spans ran tens of KB (wasting whole LLM review slots).
    # KEYWORDS alone only blocks statement keywords; the name seams
    # need the full reserved vocabulary.
    #
    # Membership criterion (churn-prone limit — both directions):
    #  * BELONGS: reserved words of ISO C (any revision, incl. the
    #    C23 additions and `_Xxx` spellings) and ISO C++ — words that
    #    cannot name a function in the language reserving them. The
    #    union serves both the c and cpp lanes (one extractor
    #    instance handles both): a C-only function literally named
    #    `new` or `class` is refused too — an accepted cost, since
    #    such names break the moment a header is included from C++.
    #  * NEVER: anything that lexes as an ordinary identifier in both
    #    languages — typedef/library names (`size_t`, `uint32_t`),
    #    project types, or identifiers that merely share a keyword
    #    prefix (`iffy`, `interior`, `intp` must keep extracting).
    RESERVED_WORDS = KEYWORDS | C_TYPE_HINTS | frozenset({
        # ISO C (C89..C23) not already in KEYWORDS / C_TYPE_HINTS
        'auto', 'restrict', 'typedef',
        '_Alignas', '_Alignof', '_Atomic', '_BitInt', '_Bool',
        '_Complex', '_Decimal128', '_Decimal32', '_Decimal64',
        '_Generic', '_Imaginary', '_Noreturn', '_Static_assert',
        '_Thread_local',
        'alignas', 'alignof', 'bool', 'constexpr', 'false', 'nullptr',
        'static_assert', 'thread_local', 'true', 'typeof_unqual',
        # ISO C++ (through C++23) not already covered above
        'and', 'and_eq', 'asm', 'bitand', 'bitor', 'catch',
        'char16_t', 'char32_t', 'char8_t', 'class', 'compl',
        'concept', 'const_cast', 'consteval', 'constinit',
        'co_await', 'co_return', 'co_yield', 'decltype', 'delete',
        'dynamic_cast', 'explicit', 'export', 'friend', 'mutable',
        'namespace', 'new', 'noexcept', 'not', 'not_eq', 'operator',
        'or', 'or_eq', 'private', 'protected', 'public',
        'reinterpret_cast', 'requires', 'static_cast', 'template',
        'this', 'throw', 'try', 'typeid', 'typename', 'using',
        'virtual', 'wchar_t', 'xor', 'xor_eq',
    })

    def _c_metadata(self, line: str, name: str) -> FunctionMetadata | None:
        """Extract return type and storage class from the text before the function name."""
        try:
            # Word-boundary match, not a plain substring split: for
            # `static int s(void)` the first `s` is inside `static`,
            # and splitting there dropped the whole prefix — losing
            # the load-bearing `static` (internal linkage) marker.
            m = re.search(
                r'(?a)\b' + re.escape(name) + r'\s*\(', line,
            )
            if m is not None:
                prefix = line[:m.start()].strip()
            else:
                prefix = line.split(name, maxsplit=1)[0].strip() if name in line else ""
            words = prefix.split()
            storage = set()
            type_words = []
            for w in words:
                w = w.strip("*")
                if w in self.STORAGE_CLASSES:
                    storage.add(w)
                elif w in self.C_TYPE_HINTS or w not in self.KEYWORDS:
                    type_words.append(w)
            # Linkage is the entry signal. `static` (internal linkage) is
            # load-bearing and must not be masked by `inline` (not a linkage
            # class) — `static inline` is still internal. `extern` wins: it is
            # external linkage, and the invalid `extern static` combo is
            # treated as external (never under-claim reachability).
            if "extern" in storage:
                visibility = "extern"
            elif "static" in storage:
                visibility = "static"
            else:
                visibility = None
            return_type = " ".join(type_words) if type_words else None
            return FunctionMetadata(visibility=visibility, return_type=return_type)
        except Exception:  # noqa: BLE001 — metadata is best-effort
            return None

    _C_LINKAGE_IDENT = r'[A-Za-z_][A-Za-z0-9_]{0,127}'
    _C_LINKAGE_TYPE = r'(?:void|bool|char|short|int|long|float|double)'
    _C_LINKAGE_PARAM = _C_LINKAGE_TYPE + r'[ \t]+' + _C_LINKAGE_IDENT
    _C_LINKAGE_HEAD = re.compile(
        r'^[ \t]*extern[ \t]+(?P<linkage>"C")[ \t]+'
        r'(?P<type>' + _C_LINKAGE_TYPE + r')[ \t]+'
        r'(?P<name>' + _C_LINKAGE_IDENT + r')[ \t]*\('
        r'(?:[ \t]*(?:void|' + _C_LINKAGE_PARAM
        + r'(?:[ \t]*,[ \t]*' + _C_LINKAGE_PARAM + r'){0,7}))?'
        r'[ \t]*\)[ \t]*\{'
    )

    @classmethod
    def _c_linkage_functions(cls, filepath: str, content: str) -> list[FunctionInfo]:
        """Closed C++ extern-C declaration prefix, not a C++ lexer/binder.

        Only a proven linkage quote token is admitted. Unknown source
        contexts decline this optional route, retaining all legacy rows.
        Existing brace events still own any returned function end.
        """
        path = str(filepath)
        if not (path.endswith('.C') or path.lower().endswith(('.cpp', '.cc', '.cxx', '.hpp', '.hh', '.hxx'))):
            return []
        if (len(content) > 65536
                or any(ch not in '\t\r\n' and not ' ' <= ch <= '~' for ch in content)):
            return []
        lines = content.split('\n')  # line-model: each line drops its trailing CR below, and offsets count it
        candidates = {}
        quotes = set()
        offset = 0
        for i, raw in enumerate(lines):
            line = raw.removesuffix('\r')
            if len(line) > cls._MAX_C_LINE or '\r' in line:
                return []
            match = cls._C_LINKAGE_HEAD.match(line)
            if match is not None and match.end() <= 4096 and match.group('name') not in cls.RESERVED_WORDS:
                candidates[i] = (match, offset)
                quotes.add(offset + match.start('linkage'))
            offset += len(raw) + 1
        if not candidates:
            return []
        masked = list(content)
        pos = 0
        while pos < len(content):
            if content.startswith('//', pos):
                stop = content.find('\n', pos + 2)
                end = len(content) if stop < 0 else stop
            elif content.startswith('/*', pos):
                stop = content.find('*/', pos + 2)
                if stop < 0:
                    return []
                end = stop + 2
            elif pos in quotes and content.startswith('"C"', pos):
                end = pos + 3
            elif (content[pos] in "\"'`\\/#"
                    or any(content.startswith(token, pos) for token in ('??', '%:', '<%', '%>', '<:', ':>'))):
                return []
            else:
                pos += 1
                continue
            for at in range(pos, end):
                if masked[at] not in '\r\n':
                    masked[at] = ' '
            pos = end
        clean = ''.join(masked).split('\n')  # line-model: compared by column with lines that still carry a CR
        braces = parens = brackets = 0
        found = []
        for i, line in enumerate(clean):
            candidate = candidates.get(i)
            if candidate is not None and braces == parens == brackets == 0:
                match, _offset = candidate
                name = match.group('name')
                if line[match.start('name'):match.end('name')] == name:
                    found.append(FunctionInfo(name=name, line_start=i + 1,
                        metadata=FunctionMetadata(visibility='extern', return_type=match.group('type'))))
            for char in line:
                if char == '{':
                    braces += 1
                elif char == '}':
                    braces -= 1
                elif char == '(':
                    parens += 1
                elif char == ')':
                    parens -= 1
                elif char == '[':
                    brackets += 1
                elif char == ']':
                    brackets -= 1
                if min(braces, parens, brackets) < 0:
                    return []
        return found if braces == parens == brackets == 0 else []

    def extract(self, _filepath: str, content: str) -> list[FunctionInfo]:
        functions = []
        seen = set()
        lines = content.split('\n')  # line-model: byte-decoded inventory content; per-line matchers are prefix-anchored or \s-tailed (\r-tolerant)

        i = 0
        while i < len(lines):
            line = lines[i]

            stripped = line.strip()
            if stripped.startswith(('#', '//')):
                i += 1
                continue

            # Cap line length before regex match — see ANSI_PATTERN
            # comment for the ReDoS rationale.
            if len(line) > self._MAX_C_LINE:
                i += 1
                continue

            match = re.match(self.ANSI_PATTERN, line)
            if match:
                name = match.group(1)
                if name not in self.RESERVED_WORDS and name not in seen:
                    functions.append(FunctionInfo(
                        name=name, line_start=i + 1,
                        metadata=self._c_metadata(line, name),
                    ))
                    seen.add(name)
                i += 1
                continue

            split_match = re.match(self.ANSI_SPLIT_PATTERN, line)
            if split_match:
                name = split_match.group(1)
                if name not in self.RESERVED_WORDS and name not in seen:
                    # K&R declarations (e.g. `z_streamp strm;`) may
                    # appear between the signature and the `{`.
                    for j in range(i + 1, min(i + 40, len(lines))):
                        fwd = lines[j].strip()
                        if fwd == '{':
                            functions.append(FunctionInfo(
                                name=name, line_start=i + 1,
                                metadata=self._c_metadata(line, name),
                            ))
                            seen.add(name)
                            break
                        if fwd.startswith(('#', '//')):
                            continue
                        if not fwd:
                            continue
                        # K&R parameter declaration: `type name;` possibly
                        # followed by a comment (`unsigned start; /* ... */`).
                        # Comment gap bounded: an unbounded gap lets a
                        # hostile line planting `/*` openers re-scan the
                        # line tail per opener — quadratic. Real one-line
                        # comments sit far inside 500 chars.
                        fwd_no_comment = re.sub(r'/\*.{0,500}?\*/', '', fwd).strip()
                        if ';' in fwd_no_comment:
                            continue
                        break
                i += 1
                continue

            knr_match = (
                re.match(self.KNR_FUNCNAME, stripped)
                or re.match(self.FUNCNAME_OPEN_PAREN, stripped)
            )
            if knr_match:
                name = knr_match.group(1)
                if name not in self.RESERVED_WORDS and name not in seen:
                    prev_idx = i - 1
                    while prev_idx >= 0 and not lines[prev_idx].strip():
                        prev_idx -= 1
                    if prev_idx >= 0:
                        prev_line = lines[prev_idx].strip()
                        prev_stripped = prev_line.rstrip('*').strip()
                        prev_words = prev_stripped.split()
                        looks_like_type = (
                            prev_words
                            and not prev_line.endswith(';')
                            and not prev_line.endswith('{')
                            and not prev_line.endswith(')')
                            # A goto label (`out:`) is a statement
                            # context, not a return type — without
                            # this, multi-line calls after a label
                            # minted phantom functions.
                            and not prev_line.endswith(':')
                            and len(prev_words) <= 4
                            and not any(w in self.KEYWORDS for w in prev_words)
                        )
                        if looks_like_type:
                            for j in range(i + 1, min(i + 40, len(lines))):
                                fwd_stripped = lines[j].strip()
                                if fwd_stripped == '{':
                                    functions.append(FunctionInfo(name=name, line_start=i + 1))
                                    seen.add(name)
                                    break
                                if fwd_stripped.startswith('#'):
                                    break

            # Multi-line opener path — handles the three cases
            # documented at MULTILINE_OPENER_PREFIX. Cheap prefix
            # match first; on hit, forward-join until paren balance,
            # then validate against the full pattern.
            if (name := self._multiline_opener_match(lines, i, seen)) is not None:
                functions.append(FunctionInfo(
                    name=name, line_start=i + 1,
                    metadata=self._c_metadata(lines[i], name),
                ))
                seen.add(name)

            i += 1

        for function in self._c_linkage_functions(_filepath, content):
            if function.name not in seen:
                functions.append(function)
                seen.add(function.name)
        functions.sort(key=lambda function: function.line_start)
        self._fill_line_ends(lines, functions)
        return functions

    def _multiline_opener_match(
        self, lines: list, i: int, seen: set,
    ) -> str | None:
        """Try matching a multi-line function-definition opener
        starting at ``lines[i]``. Returns the function name on a
        valid match (and the body opener `{` is found within a few
        lines after the close paren), else ``None``.

        Two opener shapes accepted by ``MULTILINE_OPENER_PREFIX``:
          * `<type>... <name>(...` — standard with type prefix on
            this line. Args may span multiple lines.
          * `<name>(...` with no type prefix — checked against the
            previous line being a type-only return-type line
            (``TYPE_ONLY_LINE``).

        Forward-joins up to 50 lines until paren balance. Inline
        ``/* ... */`` block comments are stripped per-line so paren
        counts aren't fooled by literal parens inside comments.
        """
        line = lines[i]
        if not self.MULTILINE_OPENER_PREFIX.match(line):
            return None

        # Determine which opener shape this is. If the line has no
        # type prefix (starts directly with `<name>(`), require the
        # previous non-blank line to be a type-only line.
        has_type_on_line = bool(re.match(
            r'(?a)^\s*[A-Za-z_][A-Za-z_0-9]*[\s*&]+[A-Za-z_]',
            line,
        ))
        if not has_type_on_line:
            prev_idx = i - 1
            while prev_idx >= 0 and not lines[prev_idx].strip():
                prev_idx -= 1
            if prev_idx < 0:
                return None
            prev = lines[prev_idx].rstrip()
            # bounded comment gap — same rationale as the K&R case above
            prev_stripped = re.sub(r'/\*.{0,500}?\*/', '', prev)
            prev_stripped = re.sub(r'//.*$', '', prev_stripped)
            if any(c in prev_stripped for c in '();:'):
                return None
            if prev_stripped.lstrip().startswith(('#', '/*', '//', '*')):
                return None
            if not self.TYPE_ONLY_LINE.match(prev_stripped):
                return None

        # Join forward until paren balance. Strip inline block
        # comments so literal `(` / `)` inside comments don't
        # corrupt the depth count.
        depth = 0
        pieces: list = []
        terminator: int | None = None
        for j in range(i, min(i + 50, len(lines))):
            text = lines[j].rstrip()
            if len(text) > self._MAX_C_LINE:
                return None
            # bounded comment gap — same rationale as the K&R case above
            text_clean = re.sub(r'/\*.{0,500}?\*/', '', text)
            text_clean = re.sub(r'//.*$', '', text_clean)
            pieces.append(text_clean)
            for ch in text_clean:
                if ch == '(':
                    depth += 1
                elif ch == ')':
                    depth -= 1
            saw_paren = sum(p.count('(') for p in pieces) > 0
            if saw_paren and depth <= 0 and j >= i:
                terminator = j
                break
        if terminator is None:
            return None

        joined = ' '.join(p.strip() for p in pieces)
        m = self.MULTILINE_OPENER_FULL.match(joined)
        if not m:
            return None
        name = m.group('name')
        if name in self.RESERVED_WORDS or name in seen:
            return None

        # Body-definition check: look for `{` within a few lines of
        # the terminator. A `;` instead means it's a declaration
        # (prototype), not a definition — skip.
        for k in range(terminator, min(terminator + 5, len(lines))):
            tail = lines[k]
            if k == terminator:
                # Strip up through the close paren to inspect what
                # follows on the same line.
                idx = tail.find(')')
                if idx >= 0:
                    after = tail[idx + 1:].lstrip()
                    if after.startswith('{'):
                        return name
                    if after.startswith(';'):
                        return None
            else:
                t = tail.strip()
                if t.startswith('{'):
                    return name
                if t.startswith(';'):
                    return None
                if t and not t.startswith(('//', '/*', '*')):
                    # First non-comment, non-empty line wasn't `{`
                    # or `;` — not a clean definition opener.
                    return None
        return None

    @staticmethod
    def _find_end_brace(lines: list[str], start: int) -> int | None:
        """Find the closing ``}`` for a C function starting at *start* (0-based).

        Tracks brace depth while skipping string literals (``"``, ``'``),
        ``//`` line comments, and ``/* */`` block comments.  Returns a
        1-based line number or ``None`` when the end cannot be determined.
        """
        depth = 0
        found_open = False
        in_string: str | None = None
        in_block_comment = False

        for i in range(start, len(lines)):
            line = lines[i]
            j = 0
            while j < len(line):
                ch = line[j]

                # Inside a block comment — look for closing `*/`.
                if in_block_comment:
                    if ch == '*' and j + 1 < len(line) and line[j + 1] == '/':
                        in_block_comment = False
                        j += 2
                        continue
                    j += 1
                    continue

                # Inside a string literal — look for the closing quote.
                if in_string is not None:
                    if ch == '\\':
                        j += 2
                        continue
                    if ch == in_string:
                        in_string = None
                    j += 1
                    continue

                # Block comment opener.
                if ch == '/' and j + 1 < len(line) and line[j + 1] == '*':
                    in_block_comment = True
                    j += 2
                    continue

                # Line comment — skip the rest of the line.
                if ch == '/' and j + 1 < len(line) and line[j + 1] == '/':
                    break

                # String opener. A single quote preceded by an
                # identifier/number character is NOT a char-literal
                # opener: C++14 digit separators (`1'000'000`) put
                # quotes inside numeric literals, and an odd count
                # left char-literal mode set for the rest of the FILE
                # (every later function lost its span). Wide-literal
                # prefixes (L'x') lose the skip — acceptable: worst
                # case one brace inside a wide char literal is
                # miscounted, vs whole-file span loss.
                if ch == '"' or (ch == "'" and not (
                        j > 0 and (line[j - 1].isalnum()
                                   or line[j - 1] == '_'))):
                    in_string = ch
                    j += 1
                    continue
                if ch == "'":
                    j += 1
                    continue

                if ch == '{':
                    depth += 1
                    found_open = True
                elif ch == '}':
                    depth -= 1

                if found_open and depth <= 0:
                    return i + 1  # 1-based

                j += 1

        return None

    @staticmethod
    def _brace_events(lines: list[str]) -> list[tuple[int, int]]:
        """One lexical pass over the whole file: ordered ``(line_idx,
        delta)`` events for every ``{`` (+1) / ``}`` (−1) outside
        strings, char literals and comments — the same skipping rules
        as :meth:`_find_end_brace`, applied once instead of once per
        function."""
        events: list[tuple[int, int]] = []
        in_string: str | None = None
        in_block_comment = False
        for i, line in enumerate(lines):
            j = 0
            while j < len(line):
                ch = line[j]
                if in_block_comment:
                    if ch == '*' and j + 1 < len(line) and line[j + 1] == '/':
                        in_block_comment = False
                        j += 2
                        continue
                    j += 1
                    continue
                if in_string is not None:
                    if ch == '\\':
                        j += 2
                        continue
                    if ch == in_string:
                        in_string = None
                    j += 1
                    continue
                if ch == '/' and j + 1 < len(line) and line[j + 1] == '*':
                    in_block_comment = True
                    j += 2
                    continue
                if ch == '/' and j + 1 < len(line) and line[j + 1] == '/':
                    break
                # Same digit-separator guard as _find_end_brace: a
                # quote preceded by an identifier/number char is not a
                # char-literal opener.
                if ch == '"' or (ch == "'" and not (
                        j > 0 and (line[j - 1].isalnum()
                                   or line[j - 1] == '_'))):
                    in_string = ch
                    j += 1
                    continue
                if ch == "'":
                    j += 1
                    continue
                if ch == '{':
                    events.append((i, 1))
                elif ch == '}':
                    events.append((i, -1))
                j += 1
        return events

    @classmethod
    def _fill_line_ends(
        cls, lines: list[str], functions: list[FunctionInfo],
    ) -> None:
        """Post-pass: fill ``line_end`` for every function that lacks it.

        Linear, not per-function: calling :meth:`_find_end_brace` per
        function scans to EOF whenever braces never re-balance, which
        is O(N²) on a crafted file of never-closing openers (``int
        fK(){`` on every line) — an effective hang at the 8 MiB
        per-file cap, and this pass runs on EVERY C/C++ file as the
        tree-sitter repair path. Instead, lex the file ONCE into brace
        events, then answer each function from the event stream:

        * ``base`` — brace depth just before the function's first
          line (prefix depth of the last event on earlier lines);
        * ``q`` — the first open-brace event at/after the start line
          (``_find_end_brace`` ignores everything before its first
          ``{``, closers included);
        * the end is ``q`` itself when preceding closers already put
          it at/below ``base`` (the reference scanner returns at a
          ``{`` whose local depth is ≤ 0), else the first later event
          where depth returns to ``base`` — precomputed as a
          next-depth-below index with a monotonic stack.

        Matches the per-function scanner on every input whose start
        line begins outside a string/comment; when the start line is
        INSIDE one (regex-extractor false positives only), the single
        global lex is the more faithful of the two.
        """
        todo = [
            f for f in functions
            if f.line_end is None and f.line_start > 0
        ]
        if not todo:
            return
        events = cls._brace_events(lines)
        m = len(events)
        if m == 0:
            return
        ev_line = [e[0] for e in events]
        depth_after: list[int] = []
        d = 0
        for _, delta in events:
            d += delta
            depth_after.append(d)
        # next_open[i]: first event index >= i whose delta is +1.
        next_open: list[int | None] = [None] * m
        nxt: int | None = None
        for i in range(m - 1, -1, -1):
            if events[i][1] == 1:
                nxt = i
            next_open[i] = nxt
        # next_below[i]: first j > i with depth_after[j] ==
        # depth_after[i] - 1 (±1 steps make this the first crossing).
        next_below: list[int | None] = [None] * m
        stack: list[int] = []
        for j in range(m):
            while stack and depth_after[stack[-1]] - 1 == depth_after[j]:
                next_below[stack.pop()] = j
            stack.append(j)
        for func in todo:
            start0 = func.line_start - 1
            p = bisect.bisect_left(ev_line, start0)
            if p >= m:
                continue
            base = depth_after[p - 1] if p > 0 else 0
            q = next_open[p]
            if q is None:
                continue
            # Events between p and q are closers, so depth_after[q]
            # <= base + 1: at most one next_below hop.
            end_idx: int | None = q
            while end_idx is not None and depth_after[end_idx] > base:
                end_idx = next_below[end_idx]
            if end_idx is not None:
                func.line_end = events[end_idx][0] + 1  # 1-based


# Opener pinned to an UNESCAPED delimiter ((?<!\\)): an unterminated
# literal whose interior repeats escaped delimiters (`"` + `\"`*n)
# otherwise makes every embedded delimiter a fresh match attempt that
# re-scans to the end of the line — quadratic on a hostile planted
# line (measured exp 2.26; pinned, exp 1.0). On a well-formed token
# stream no string opens at an escaped delimiter, so the strip is
# unchanged; dropping the pin re-opens the quadratic.
_JAVA_STRING_RE = re.compile(r'(?<!\\)"(?:[^"\\]|\\.)*"')
_JAVA_CHAR_RE = re.compile(r"'(?:[^'\\]|\\.)'")


def _count_braces_outside_strings(line: str) -> int:
    cleaned = _JAVA_STRING_RE.sub("", line)
    # Char literals ('{' / '}') and line comments can also carry
    # braces; a commented `}` decremented the tracked depth below the
    # class depth and silently cleared class attribution for every
    # following method. Strip both AFTER string removal (a `//` inside
    # a string is already gone by then).
    cleaned = _JAVA_CHAR_RE.sub("", cleaned)
    idx = cleaned.find("//")
    if idx >= 0:
        cleaned = cleaned[:idx]
    return cleaned.count("{") - cleaned.count("}")


def _java_regex_code_mask(content: str) -> str | None:
    """Blank lexical noncode at identical offsets for Java regex fallback.

    This is not Unicode-escape preprocessing or Java grammar validation.
    Raw Unicode escapes decline this mask: their decoded delimiters/line
    breaks cannot safely share the physical row model. The caller retains
    its entire legacy input on decline, never a partial masked prefix.
    """
    if "\\u" in content:
        # Includes ineligible escapes; no guessed preprocessing parity.
        return None
    out = list(content)
    state = "code"
    i = 0
    while i < len(content):
        c = content[i]
        width = 1
        if state == "code":
            if content.startswith("//", i):
                state, width = "line", 2
            elif content.startswith("/*", i):
                state, width = "block", 2
            elif content.startswith('"""', i):
                state, width = "text", 3
            elif c in ("\"", "'"):
                state = c
            else:
                i += 1
                continue
        elif state == "line":
            if c in "\r\n":
                state = "code"
        elif state == "block":
            if content.startswith("*/", i):
                state, width = "code", 2
        elif state == "text":
            if c == "\\":
                width = min(2, len(content) - i)
            elif content.startswith('"""', i):
                state, width = "code", 3
        elif c == "\\":
            width = min(2, len(content) - i)
        elif c == state:
            state = "code"
        # Unterminated ordinary literals remain masked instead of making
        # recovered source text look like a known method declaration.
        for at in range(i, i + width):
            if content[at] in "\r\n":
                continue
            out[at] = " "
        i += width
    return "".join(out)


class JavaExtractor:
    """Extract methods from Java files using regex.

    Metadata: class_name, visibility, return_type, parameters (typed).
    Missing without tree-sitter: annotations (@RequestMapping etc).
    """

    # `((?:public|private|protected|static|\s)+)` — `\s` is in the
    # alternation AND repeated, so a long whitespace run before any
    # method-shaped tail must be backtracked one space at a time on a
    # failed match. Combined with the `(?:throws\s+[\w,\s]+)?` tail
    # also consuming `\s`, a degenerate Java line like
    # `"public " + " " * 50000 + ";\n"` (no trailing `{`) hits the
    # backtracking. Cap line length before regex match. Real Java
    # method headers are well under 8 KB; 16 KB leaves headroom for
    # generated annotations / generics-heavy signatures while
    # refusing pathological input.
    PATTERN = r'(?<!\s)((?:public|private|protected|static|\s){1,64})([\w<>\[\]]{1,256})\s+(\w+)\s*\(([^)]{0,1000})\)\s*(?:throws\s[\w,\s]{1,500})?\{'
    _MAX_JAVA_LINE = 16 * 1024

    # Additional ASCII Java method-name domain only. Keep the original
    # Unicode-word pattern/captures untouched; raw $ spelling is not an alias.
    _DOLLAR_PATTERN = PATTERN.replace(
        r"(\w+)", r"([A-Za-z_$][A-Za-z0-9_$]{0,127})", 1,
    )

    # Contiguous, bounded source type spelling only: no type-resolution claim.
    # Keep every capture position and the original plain/dollar patterns intact.
    _QUALIFIED_RETURN_PATTERN = PATTERN.replace(
        r"([\w<>\[\]]{1,256})",
        r"((?:[A-Za-z_$][A-Za-z0-9_$]{0,63}\.){1,7}"
        r"[A-Za-z_$][A-Za-z0-9_$]{0,63}(?:\[\]){0,8})",
        1,
    ).replace(
        r"((?:public|private|protected|static|\s){1,64})",
        r"((?:(?<![^ \t\r\f{};)])(?:public|private|protected|static|final|synchronized|strictfp|abstract|native|default)"
        r"(?=[ \t\r\f])|[ \t\r\f]){1,64})",
        1,
    )
    _QUALIFIED_THROWS_PATTERN = PATTERN.replace(
        r"(?:throws\s[\w,\s]{1,500})?",
        r"throws[ \t]{1,64}[^{};\r\n]{1,500}",
        1,
    ).replace(
        r"((?:public|private|protected|static|\s){1,64})",
        r"((?:(?<![^ \t\r\f{};)])(?:public|private|protected|static|final|synchronized|strictfp|abstract|native|default)"
        r"(?=[ \t\r\f])|[ \t\r\f]){1,64})",
        1,
    )
    _EXTENDED_LITERAL_NAME_PATTERN = PATTERN.replace(
        r"(\w+)", r"([^\s(){};]{1,128})", 1,
    ).replace(
        r"((?:public|private|protected|static|\s){1,64})",
        r"((?:(?<![^ \t\r\f{};)])(?:public|private|protected|static|final|synchronized|strictfp|abstract|native|default)"
        r"(?=[ \t\r\f])|[ \t\r\f]){1,64})",
        1,
    )
    _QUALIFIED_RETURN_KEYWORDS = frozenset({
        "abstract", "assert", "boolean", "break", "byte", "case", "catch",
        "char", "class", "const", "continue", "default", "do", "double",
        "else", "enum", "extends", "final", "finally", "float", "for",
        "goto", "if", "implements", "import", "instanceof", "int",
        "interface", "long", "native", "new", "package", "private",
        "protected", "public", "return", "short", "static", "strictfp",
        "super", "switch", "synchronized", "this", "throw", "throws",
        "transient", "try", "void", "volatile", "while", "true", "false",
        "null", "_",
    })

    @staticmethod
    def _split_params_respecting_generics(params_str: str) -> list[str]:
        """Split parameter string on top-level commas only."""
        parts: list[str] = []
        depth = 0
        current: list[str] = []
        for ch in params_str:
            if ch == "<":
                depth += 1
            elif ch == ">":
                depth -= 1
            if ch == "," and depth == 0:
                parts.append("".join(current))
                current = []
            else:
                current.append(ch)
        if current:
            parts.append("".join(current))
        return parts

    @staticmethod
    def _extended_literal_java_name(name: str) -> bool:
        """Admit bounded literal currency/mark names without broadening dollar names.

        Only letter/number-letter/currency/connector starts and ordinary
        letter/digit/mark continuations are proved. Ignorable format/control
        characters and raw escape preprocessing are outside this domain.
        """
        if not name or len(name) > 128 or "$" in name:
            return False
        categories = [unicodedata.category(char) for char in name]
        if not any(category in {"Sc", "Mn", "Mc"} for category in categories):
            return False
        for index, category in enumerate(categories):
            start = category.startswith("L") or category in {"Nl", "Sc", "Pc"}
            if not start and (index == 0 or category not in {"Mn", "Mc", "Nd"}):
                return False
        return True

    @classmethod
    def _multiline_parameter_matches(cls, masked: str, raw_content: str):
        """Find bounded ASCII headers whose parameter list crosses a newline.

        The original name/type/opener must occur on the first physical row.
        Candidates still need the separate lexical direct-class owner proof.
        """
        pattern = cls.PATTERN.replace(
            r"((?:public|private|protected|static|\s){1,64})",
            r"((?:(?<![^ \t\r\f{};)])(?:public|private|protected|static|final|synchronized|strictfp|abstract|native|default)"
            r"(?=[ \t\r\f])|[ \t\r\f]){1,64})",
            1,
        )
        lines = masked.split("\n")  # line-model: the matches allow a CR, and rows are joined again with their CR
        raw_lines = raw_content.split("\n")  # line-model: only the line length counts
        additional: dict[int, list[re.Match[str]]] = {}
        for start, first in enumerate(lines):
            if "(" not in first or len(raw_lines[start]) > cls._MAX_JAVA_LINE:
                continue
            window = first
            for end in range(start + 1, min(len(lines), start + 8)):
                if len(raw_lines[end]) > cls._MAX_JAVA_LINE:
                    break
                window += "\n" + lines[end]
                if len(window) > 2048:
                    break
                for match in re.finditer(pattern, window):
                    # No later-row suffix or already-supported one-row header.
                    if (match.start(3) >= len(first)
                            or match.start(4) > len(first)
                            or "\n" not in match.group(4)
                            # A generic constructor's <T> is not a return type.
                            or not re.fullmatch(
                                r"[A-Za-z_][A-Za-z0-9_]*(?:<[A-Za-z0-9_<>]+>)?(?:\[\]){0,8}",
                                match.group(2),
                            )
                            # Spaced annotation names cannot supply a type.
                            or first[:match.start()].rstrip(" \t\r\f").endswith("@")
                            or not all(char in " \t\r\n\f" or "!" <= char <= "~"
                                       for char in match.group(0))
                            or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", match.group(3))
                            or match.group(2) in cls._QUALIFIED_RETURN_KEYWORDS - {
                                "boolean", "byte", "char", "double", "float", "int",
                                "long", "short", "void",
                            }
                            # Annotation argument lists and nested expressions
                            # need a grammar rather than this closed fallback.
                            or any(char in match.group(4) for char in "@(){};=")):
                        continue
                    additional.setdefault(start + 1, []).append(match)
                if start + 1 in additional or "{" in lines[end] or ";" in lines[end]:
                    break
        return additional

    @classmethod
    def _qualified_throws_matches(cls, line: str):
        """Closed one-row qualified exception lists; no exception type binding."""
        for match in re.finditer(cls._QUALIFIED_THROWS_PATTERN, line):
            prefix = line[:match.start()].rstrip(" \t\r\f")
            if (prefix.endswith((".", "@"))
                    or not re.fullmatch(
                        r"[A-Za-z_][A-Za-z0-9_]*(?:<[A-Za-z0-9_<>]+>)?(?:\[\]){0,8}",
                        match.group(2),
                    )
                    or match.group(2) in cls._QUALIFIED_RETURN_KEYWORDS - {
                        "boolean", "byte", "char", "double", "float", "int",
                        "long", "short", "void",
                    }
                    or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", match.group(3))
                    or match.group(3) in cls._QUALIFIED_RETURN_KEYWORDS):
                continue
            # Parameter annotations/nested expression syntax are outside this
            # extra path, as are line continuations and raw non-ASCII headers.
            if (any(char in match.group(4) for char in "@(){};=")
                    or not all(char in " \t\r\f" or "!" <= char <= "~"
                               for char in match.group(0))):
                continue
            tail = line[match.end(4):match.end()]
            clause = re.fullmatch(r"\)[ \t]*throws[ \t]+([^{};\r\n]{1,500})\{", tail)
            if clause is None:
                continue
            names = [name.strip(" \t") for name in clause.group(1).split(",")]
            if not 1 <= len(names) <= 8 or not any("." in name for name in names):
                continue
            if any(not re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_]{0,63}(?:\.[A-Za-z_][A-Za-z0-9_]{0,63}){0,7}", name,
                    ) or any(part in cls._QUALIFIED_RETURN_KEYWORDS for part in name.split("."))
                   for name in names):
                continue
            yield match

    @classmethod
    def _same_row_direct_member_matches(cls, masked: str, multiline=None):
        """Prove owners for extra plain and qualified-type headers in named classes.

        Only lexical brace ownership is claimed. Anonymous bodies, initialiser
        blocks, complex class headers and excessive nesting add no new facts.
        Existing first-match and dollar-name contracts remain independent.
        """
        depth = 0
        owners: dict[int, str] = {}
        additional: dict[int, list[tuple[re.Match[str], str]]] = {}
        multiline = multiline or {}
        for row, line in enumerate(masked.split("\n"), 1):  # line-model: columns belong to the masked text; the patterns end before a CR
            openings = {
                match.end() - 1: match.group(1)
                for match in re.finditer(
                    r"\bclass[ \t]{1,64}([A-Za-z_$][A-Za-z0-9_$]{0,127})[ \t]{0,64}\{",
                    line,
                )
            }
            candidates = {}
            if len(line) <= cls._MAX_JAVA_LINE:
                plain = list(re.finditer(cls.PATTERN, line))[1:]
                qualified = []
                for match in re.finditer(cls._QUALIFIED_RETURN_PATTERN, line):
                    # No suffix alias after a spaced/comment-separated dot.
                    # Modifier-looking prefixes stay part of a type identifier.
                    if line[:match.start()].rstrip(" \t\r\f").endswith("."):
                        continue
                    components = match.group(2).split("[", 1)[0].split(".")
                    if (match.group(3) in cls._QUALIFIED_RETURN_KEYWORDS
                            or any(part in cls._QUALIFIED_RETURN_KEYWORDS for part in components)):
                        continue
                    qualified.append(match)
                throws = list(cls._qualified_throws_matches(line))
                for match in [*plain, *qualified, *throws, *multiline.get(row, ())]:
                    if (match.group(2) != "record" and len(match.group(2)) <= 256
                            and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", match.group(3))):
                        candidates[match.start(3)] = match
                for match in re.finditer(cls._EXTENDED_LITERAL_NAME_PATTERN, line):
                    # No shorter return-type alias after a qualified/spaced dot.
                    if line[:match.start()].rstrip(" \t\r\f").endswith("."):
                        continue
                    if (match.group(2) != "record"
                            and cls._extended_literal_java_name(match.group(3))):
                        candidates[match.start(3)] = match
            for column, char in enumerate(line):
                if column in candidates and depth in owners:
                    additional.setdefault(row, []).append((candidates[column], owners[depth]))
                if char == "{":
                    depth += 1
                    if depth <= 128 and column in openings:
                        owners[depth] = openings[column]
                elif char == "}" and depth:
                    owners.pop(depth, None)
                    depth -= 1
        return additional

    def extract(self, _filepath: str, content: str) -> list[FunctionInfo]:
        functions = []
        current_class = None
        brace_depth = 0
        class_depth = -1

        masked = _java_regex_code_mask(content)
        multiline = self._multiline_parameter_matches(masked, content) if masked is not None else {}
        additional_members = self._same_row_direct_member_matches(masked, multiline) if masked is not None else {}
        masked_lines = (content if masked is None else masked).split('\n')  # line-model: pairs with the lines of the next statement
        for i, (raw_line, line) in enumerate(zip(content.split('\n'), masked_lines), 1):  # line-model: byte-decoded inventory content; per-line matchers are prefix-anchored or strip()-normalised
            stripped = line.lstrip()

            # Comment-only lines never affect brace depth — count
            # AFTER the skip so a comment like `// matches '}'` can't
            # clear class attribution.
            if stripped.startswith(("//", "/*")):
                continue

            brace_depth += _count_braces_outside_strings(line)

            class_match = re.search(r'\bclass\s+(\w+)', line)
            if class_match:
                current_class = class_match.group(1)
                class_depth = brace_depth

            if current_class is not None and brace_depth < class_depth:
                current_class = None
                class_depth = -1

            # Cap line length before regex match — see PATTERN comment
            # for the ReDoS rationale.
            if len(raw_line) > self._MAX_JAVA_LINE:
                continue

            matches = []
            additional_owners = {}
            match = re.search(self.PATTERN, line)
            if match is not None:
                matches.append(match)
            for candidate, owner in additional_members.get(i, ()):
                matches.append(candidate)
                additional_owners[candidate.start(3)] = owner
            if masked is not None:
                # New names need the existing exact-offset code mask. The
                # legacy fallback on unverified raw Unicode input stays as-is.
                for candidate in re.finditer(self._DOLLAR_PATTERN, line):
                    if ("$" in candidate.group(3)
                            # Only the new identifier domain is narrowed: a
                            # declaration/modifier keyword is not a return
                            # type (records and indented constructors otherwise
                            # resemble this approximate method header).
                            and candidate.group(2) not in {
                                "abstract", "assert", "break", "case", "catch",
                                "class", "const", "continue", "default", "do",
                                "else", "enum", "exports", "extends", "final",
                                "finally", "for", "goto", "if", "implements",
                                "import", "instanceof", "interface", "module",
                                "native", "new", "open", "opens", "package",
                                "permits", "private", "protected", "provides",
                                "public", "record", "requires", "return",
                                "sealed", "static", "strictfp", "super",
                                "switch", "synchronized", "this", "throw",
                                "throws", "to", "transient", "transitive",
                                "try", "uses", "var", "volatile", "while",
                                "with", "yield", "true", "false", "null",
                            }
                            and all(char in " \t\r\f" or "!" <= char <= "~"
                                    for char in candidate.group(0))):
                        matches.append(candidate)
            for match in sorted(matches, key=lambda match: match.start(3)):
                modifiers = match.group(1).strip()
                return_type = match.group(2)
                name = match.group(3)
                params_str = match.group(4).strip()

                # `new Runnable() {` (anonymous class) matches the
                # method pattern with return_type='new' — a keyword,
                # never a real return type. Same for other reserved
                # words a statement can put before `Name(...) {`.
                if return_type in ('new', 'return', 'throw', 'else'):
                    continue
                if masked is not None:
                    # Reserved modifiers cannot be Java return types: without
                    # this check an indented constructor can look like a method.
                    if return_type in {
                        "public", "private", "protected", "static", "final",
                        "abstract", "native", "synchronized", "strictfp",
                        "default", "transient", "volatile",
                    }:
                        continue
                    # `record` is contextual. Prove only an ordinary top-level
                    # record declaration; preserve ambiguous nested/type uses.
                    if (return_type == "record"
                            and brace_depth - _count_braces_outside_strings(line) == 0
                            and re.fullmatch(
                                r"[ \t]*+(?:(?:public|final|abstract)[ \t]++)*record[ \t]++",
                                line[:match.start(3)],
                            ) is not None):
                        continue
                if name not in ('if', 'for', 'while', 'switch', 'try', 'catch'):
                    visibility = None
                    for v in ('public', 'private', 'protected'):
                        if v in modifiers:
                            visibility = v
                            break

                    # Parse parameters
                    parameters = []
                    if params_str:
                        for p in self._split_params_respecting_generics(params_str):
                            parts = p.strip().split()
                            if len(parts) >= 2:
                                pname = parts[-1]
                                ptype = " ".join(parts[:-1])
                                parameters.append((pname, ptype))

                    functions.append(FunctionInfo(
                        name=name, line_start=i,
                        metadata=FunctionMetadata(
                            class_name=additional_owners.get(match.start(3), current_class),
                            visibility=visibility,
                            return_type=return_type,
                            parameters=parameters,  # type: ignore[arg-type]
                        ),
                    ))

        return functions


class GoExtractor:
    """Extract functions from Go files using regex.

    Metadata: class_name (receiver type), visibility (exported/unexported).
    Missing without tree-sitter: parameters (Go's `a, b int` shared-type
    syntax can't be parsed reliably with regex), return types.
    """

    # Go identifiers contain Unicode letters, underscores and subsequent
    # decimal digits. Capture candidates, then reject Python \w's broader
    # numeric categories. Preserve spelling: confusables are distinct names.
    # Go whitespace is explicit; Python \s would also accept e.g. NBSP.
    PATTERN = r'^[ \t\r]*func[ \t\r]+(?:\((?:(\w+)[ \t\r]+)?(\*?\w+)\)[ \t\r]+)?(\w+)[ \t\r]*\('
    _KEYWORDS = frozenset({
        'break', 'default', 'func', 'interface', 'select',
        'case', 'defer', 'go', 'map', 'struct',
        'chan', 'else', 'goto', 'package', 'switch',
        'const', 'fallthrough', 'if', 'range', 'type',
        'continue', 'for', 'import', 'return', 'var',
    })

    @classmethod
    def _valid_identifier(cls, name: str) -> bool:
        if not name or name in cls._KEYWORDS:
            return False
        for index, char in enumerate(name):
            category = unicodedata.category(char)
            if char == '_' or category.startswith('L'):
                continue
            if index == 0 or category != 'Nd':
                return False
        return True

    def extract(self, _filepath: str, content: str) -> list[FunctionInfo]:
        functions = []

        for i, line in enumerate(content.split('\n'), 1):  # line-model: byte-decoded inventory content; per-line matchers are prefix-anchored or strip()-normalised
            match = re.match(self.PATTERN, line)
            if match:
                # match.group(1) is the receiver variable name (e.g. "s"); unused
                receiver_type = match.group(2)  # e.g. "*Server"
                name = match.group(3)
                class_name = receiver_type.lstrip("*") if receiver_type else None
                identifiers = (name, match.group(1), class_name)
                if any(not self._valid_identifier(value) for value in identifiers
                       if value is not None):
                    continue
                exported = unicodedata.category(name[0]) == 'Lu'
                functions.append(FunctionInfo(
                    name=name, line_start=i,
                    metadata=FunctionMetadata(
                        class_name=class_name,
                        visibility="exported" if exported else None,
                    ),
                ))

        return functions


class LuaExtractor:
    """Extract functions from Lua files using regex with ``end``-keyword
    depth tracking for ``line_end`` computation.

    Lua function patterns:
      - ``function name(...)`` — global function
      - ``local function name(...)`` — local function
      - ``function Module.name(...)`` — module function (dot syntax)
      - ``function Class:method(...)`` — method (colon syntax, stored as Class.method)
      - ``M.name = function(...)`` / ``local name = function(...)`` — assigned anonymous
    """

    # Named function declarations (global, local, module dot, method colon).
    _NAMED_PAT = re.compile(
        r'^(?P<local>local\s+)?function\s+'
        r'(?P<name>[\w.]+(?::[\w]+)?)\s*\((?P<params>[^)]*)\)',
    )
    # Assigned anonymous: ``M.name = function(...)`` or ``local name = function(...)``.
    _ASSIGN_PAT = re.compile(
        r'^(?P<local>local\s+)?(?P<name>[\w.]+)\s*=\s*function\s*\((?P<params>[^)]*)\)',
    )

    # Block-opening keywords that push the ``end`` depth.
    # ``do`` is intentionally excluded: it appears as part of ``for ... do``
    # / ``while ... do`` (already counted by ``for`` / ``while``).
    # Standalone ``do ... end`` blocks are extremely rare and the minor
    # depth error is acceptable vs double-counting every for/while loop.
    _BLOCK_OPEN = re.compile(
        r'\b(?:function|if|for|while)\b',
    )
    # ``repeat`` opens a block closed by ``until``, not ``end``.
    _BLOCK_EVENT = re.compile(r"\b(?:function|if|for|while|end)\b")
    _REPEAT = re.compile(r'\brepeat\b')
    _UNTIL = re.compile(r'\buntil\b')
    _END = re.compile(r'\bend\b')

    @staticmethod
    def _parse_lua_params(params_str: str) -> list[tuple[str, str | None]]:
        """Parse Lua parameter names from a parenthesized param string."""
        params = []
        for p in params_str.split(","):
            name = p.strip()
            if name and name != "...":
                params.append((name, None))
            elif name == "...":
                params.append(("...", None))
        return params  # type: ignore[return-value]

    @staticmethod
    def _strip_strings_and_comments(line: str) -> str:
        """Replace string contents and ``--`` line comments with spaces.

        Without this, keywords inside strings (e.g. ``["function"] = name``)
        confuse the block-depth tracker.
        """
        out = list(line)
        in_str: str | None = None
        i = 0
        while i < len(out):
            ch = out[i]
            if in_str is not None:
                if ch == '\\':
                    out[i] = ' '
                    if i + 1 < len(out):
                        out[i + 1] = ' '
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                else:
                    out[i] = ' '
                i += 1
                continue
            if ch in ('"', "'"):
                in_str = ch
                i += 1
                continue
            if ch == '-' and i + 1 < len(out) and out[i + 1] == '-':
                for j in range(i, len(out)):
                    out[j] = ' '
                break
            i += 1
        return ''.join(out)

    @classmethod
    def _leading_comment_header_lines(cls, content: str) -> list[str] | None:
        """Mask only a bounded, closed long-comment prefix for headers.

        After the first code/unknown token, the legacy scanner is unchanged.
        No quote, long-string, nested-comment or whole-file lexical proof.
        """
        if len(content) > 64 * 1024:
            return None
        pos = 0
        ranges: list[tuple[int, int]] = []
        for _ in range(256):
            while pos < len(content) and content[pos] in " \t\r\n":
                pos += 1
            if not content.startswith("--", pos):
                break
            opener = cls._LONG_COMMENT_OPEN.match(content, pos)
            if opener is None:
                newline = content.find("\n", pos)
                if newline < 0:
                    break
                pos = newline + 1
                continue
            close = "]" + opener.group(1) + "]"
            stop = content.find(close, opener.end())
            if stop < 0:
                return None
            # Nested-looking comment delimiters are outside this closed
            # admission domain, even though Lua itself does not nest them.
            if cls._LONG_COMMENT_OPEN.search(content, opener.end(), stop):
                return None
            end = stop + len(close)
            ranges.append((pos, end))
            pos = end
        else:
            return None
        if not ranges:
            return None
        masked = list(content)
        for start, end in ranges:
            for i in range(start, end):
                if masked[i] not in "\r\n":
                    masked[i] = " "
        return "".join(masked).split("\n")  # line-model: the caller strips each line

    def extract(self, _filepath: str, content: str) -> list[FunctionInfo]:
        lines = content.split('\n')  # line-model: byte-decoded inventory content; per-line matchers are prefix-anchored or strip()-normalised
        functions: list[FunctionInfo] = []
        seen: set = set()

        header_lines = self._leading_comment_header_lines(content)
        for i, raw_line in enumerate(lines if header_lines is None else header_lines, 1):
            line = raw_line.strip()
            if line.startswith('--'):
                continue
            m = self._NAMED_PAT.match(line)
            if m:
                raw_name = m.group('name')
                # Colon syntax ``Class:method`` → store as ``Class.method``.
                name = raw_name.replace(':', '.')
                is_local = bool(m.group('local'))
                params = self._parse_lua_params(m.group('params'))
                # Explicit local declarations own distinct physical bodies.
                identity = (name, i) if is_local else name
                if identity not in seen:
                    param_strs = [n for n, _ in params]
                    sig = f"{name}({', '.join(param_strs)})"
                    functions.append(FunctionInfo(
                        name=name,
                        line_start=i,
                        signature=sig,
                        metadata=FunctionMetadata(
                            visibility="private" if is_local else "public",
                            parameters=params,
                        ),
                    ))
                    seen.add(identity)
                continue
            m = self._ASSIGN_PAT.match(line)
            if m:
                name = m.group('name')
                is_local = bool(m.group('local'))
                params = self._parse_lua_params(m.group('params'))
                # Explicit local declarations own distinct physical bodies.
                identity = (name, i) if is_local else name
                if identity not in seen:
                    param_strs = [n for n, _ in params]
                    sig = f"{name}({', '.join(param_strs)})"
                    functions.append(FunctionInfo(
                        name=name,
                        line_start=i,
                        signature=sig,
                        metadata=FunctionMetadata(
                            visibility="private" if is_local else "public",
                            parameters=params,
                        ),
                    ))
                    seen.add(identity)

        # Post-pass: compute line_end via end-keyword depth tracking.
        self._fill_line_ends(lines, functions)
        return functions

    # Long-bracket comment opener: ``--[[`` with optional ``=`` level
    # (``--[=[`` closes with ``]=]``).
    _LONG_COMMENT_OPEN = re.compile(r'--\[(=*)\[')

    @classmethod
    def _mask_long_comments(cls, lines: list[str]) -> list[str]:
        """Blank the interiors of (possibly multi-line) ``--[[ … ]]``
        long comments, level-aware, so ``end`` / ``function`` keywords
        inside them can't skew the block-depth tracker (a commented
        ``end`` truncated the enclosing function's span, dropping the
        tail of the body from review). Everything else (short comments,
        quoted strings) stays with the per-line stripper; a ``--[[``
        inside a quoted string is a rare false trigger we accept."""
        masked: list[str] = []
        close: str | None = None
        for line in lines:
            out: list[str] = []
            pos = 0
            while pos < len(line):
                if close is not None:
                    k = line.find(close, pos)
                    if k < 0:
                        out.append(' ' * (len(line) - pos))
                        pos = len(line)
                    else:
                        end = k + len(close)
                        out.append(' ' * (end - pos))
                        pos = end
                        close = None
                    continue
                m = cls._LONG_COMMENT_OPEN.search(line, pos)
                if m is None:
                    out.append(line[pos:])
                    break
                out.append(line[pos:m.start()])
                out.append(' ' * (m.end() - m.start()))
                close = ']' + m.group(1) + ']'
                pos = m.end()
            masked.append(''.join(out))
        return masked

    def _fill_line_ends(
        self, lines: list[str], functions: list[FunctionInfo],
    ) -> None:
        """Compute ``line_end`` for each function from ONE depth pass.

        Strip each masked line once and retain keyword events in source
        order. Per-line minimum depths detect an end BEFORE a later opener
        on that same row. The first opener's own baseline excludes any
        preceding closer when a caller starts on a mixed-token row.

        Shared scanning remains linear in source tokens; range-minimum
        preprocessing and per-function binary queries retain the existing
        O(lines log lines) / O(log lines) bounds. No new Lua lexer: the
        existing string/comment and standalone-do limitations remain.
        """
        todo = [f for f in functions if f.line_end is None]
        if not todo:
            return
        masked = self._mask_long_comments(lines)
        n = len(masked)
        if n == 0:
            return
        opens: list[int] = []
        minima: list[int] = []
        first_open_base: list[int | None] = []
        first_open_min: list[int | None] = []
        d = 0
        for raw in masked:
            stripped = self._strip_strings_and_comments(raw)
            n_open = 0
            low: int | None = None
            base: int | None = None
            after_open: int | None = None
            for event in self._BLOCK_EVENT.finditer(stripped):
                if event.group(0) == "end":
                    d -= 1
                else:
                    if base is None:
                        base = d
                    n_open += 1
                    d += 1
                low = d if low is None else min(low, d)
                if base is not None:
                    after_open = d if after_open is None else min(after_open, d)
            opens.append(n_open)
            minima.append(d if low is None else low)
            first_open_base.append(base)
            first_open_min.append(after_open)
        # next_open_line[i]: first line >= i with an opener.
        next_open_line: list[int | None] = [None] * n
        no: int | None = None
        for i in range(n - 1, -1, -1):
            if opens[i] > 0:
                no = i
            next_open_line[i] = no
        # Sparse table over prefix for range-minimum queries.
        log = [0] * (n + 1)
        for i in range(2, n + 1):
            log[i] = log[i >> 1] + 1
        table: list[list[int]] = [minima]
        k = 1
        while (1 << k) <= n:
            prev = table[k - 1]
            half = 1 << (k - 1)
            table.append([
                min(prev[i], prev[i + half])
                for i in range(n - (1 << k) + 1)
            ])
            k += 1

        def _rmq(lo: int, hi: int) -> int:
            span = log[hi - lo + 1]
            return min(table[span][lo],
                       table[span][hi - (1 << span) + 1])

        def _first_leq(lo: int, val: int) -> int | None:
            """First line index >= lo with prefix[idx] <= val."""
            if lo >= n or _rmq(lo, n - 1) > val:
                return None
            hi = n - 1
            while lo < hi:
                mid = (lo + hi) // 2
                if _rmq(lo, mid) <= val:
                    hi = mid
                else:
                    lo = mid + 1
            return lo

        for func in todo:
            start0 = func.line_start - 1
            if start0 >= n:
                continue
            o = next_open_line[start0]
            if o is None:
                continue
            base = first_open_base[o]
            low = first_open_min[o]
            assert base is not None and low is not None
            j = o if low <= base else _first_leq(o + 1, base)
            if j is not None:
                func.line_end = j + 1  # 1-based

    def _find_end(self, lines: list[str], start_idx: int) -> int | None:
        """Find the matching ``end`` for a function starting at ``start_idx``
        (0-based). Returns 1-based line number, or None.

        Reference scanner (see :meth:`_fill_line_ends` for why the
        production path answers from one shared depth pass instead of
        calling this per header); kept as the semantics oracle the
        depth-pass path is differential-tested against.
        """
        depth = 0
        found_open = False
        for i in range(start_idx, len(lines)):
            stripped = self._strip_strings_and_comments(lines[i])
            for event in self._BLOCK_EVENT.finditer(stripped):
                if event.group(0) == "end":
                    if not found_open:
                        continue
                    depth -= 1
                    if depth <= 0:
                        return i + 1
                else:
                    found_open = True
                    depth += 1
        return None


def _hash_brace_end(lines: list[str], start_idx: int,
                    max_scan: int = 4000, *,
                    shell_escaped_braces: bool = False) -> int | None:
    """Find the closing ``}`` for a brace-delimited body starting at
    ``start_idx`` (0-based) in a ``#``-commented language (Perl, shell).

    String-aware (``"``/``'``) and strips ``#`` line comments outside
    strings so braces inside comments/strings don't corrupt the depth
    count. Returns a 1-based line number, or None.
    """
    depth = 0
    found_open = False
    for i in range(start_idx, min(start_idx + max_scan, len(lines))):
        line = lines[i]
        in_str: str | None = None
        j = 0
        while j < len(line):
            ch = line[j]
            if in_str is not None:
                if ch == '\\':
                    j += 2
                    continue
                if ch == in_str:
                    in_str = None
                j += 1
                continue
            if (shell_escaped_braces and ch == '\\' and j + 1 < len(line)
                    and line[j + 1] in ('\\', '{', '}')):
                # Shell unquoted escapes make the next brace literal.
                # Consume backslash pairs so only an odd slash escapes it.
                # Other quote/word/expansion handling retains legacy policy.
                j += 2
                continue
            if ch in ('"', "'"):
                in_str = ch
                j += 1
                continue
            if ch == '#' and (j == 0 or line[j - 1].isspace()):
                # Line comment. Only a `#` STARTING a word counts:
                # shell `${#var}` / `$#` and Perl `$#array` put `#`
                # mid-expression, and treating those as comments
                # discarded the rest of the line — including closing
                # braces — permanently skewing the depth count (the
                # `{` of `${#…}` had already been counted). A mid-word
                # `#` in Perl IS a comment, but miscounting a stray
                # brace in trailing comment text is the far cheaper
                # miss than losing spans on every `${#…}` use.
                break
            if ch == '{':
                depth += 1
                found_open = True
            elif ch == '}':
                depth -= 1
            if found_open and depth <= 0:
                return i + 1  # 1-based
            j += 1
    return None


def _fill_hash_brace_ends(lines: list[str], functions: list[FunctionInfo],
                         max_scan: int = 4000) -> None:
    """Share the bounded hash-language span work across physical headers.

    Keep the reference walker's per-line quote state and hash-comment rule.
    Only admitted brace tokens reach the existing indexed C span helper, so
    C-specific comment syntax cannot reinterpret Perl operators or literals.
    """
    brace_lines = []
    for line in lines:
        braces = []
        quote = None
        pos = 0
        while pos < len(line):
            char = line[pos]
            if quote is not None:
                if char == '\\':
                    pos += 2
                    continue
                if char == quote:
                    quote = None
            elif char in ('"', "'"):
                quote = char
            elif char == '#' and (pos == 0 or line[pos - 1].isspace()):
                break
            elif char in '{}':
                braces.append(char)
            pos += 1
        brace_lines.append(''.join(braces))
    CExtractor._fill_line_ends(brace_lines, functions)
    for function in functions:
        if (function.line_end is not None
                and function.line_end > function.line_start + max_scan - 1):
            function.line_end = None


class PerlExtractor:
    """Extract Perl subroutines using regex with brace tracking.

    Matches ``sub name { ... }`` (attributes / prototypes tolerated
    between name and brace). No tree-sitter grammar is wired for Perl;
    a regex fallback returning names + spans is sufficient for the
    checklist to carry Perl code as reviewable units.
    """

    _SUB_RE = re.compile(
        r'^\s*sub\s+([A-Za-z_]\w*+(?:::[A-Za-z_]\w*+)*+)'
        r'(?=$|[\s({;#]|:(?!:))'
    )

    _LEXICAL_SUB_RE = re.compile(
        r'^[ \t]*(?:my|state)[ \t]+sub[ \t]+'
        r'([A-Za-z_][A-Za-z0-9_]{0,127})[ \t]*\{'
    )
    _LEXICAL_SUB_LINE_CAP = 16 * 1024

    def extract(self, _filepath: str, content: str) -> list[FunctionInfo]:
        from .perl_literal import lexical_perl_view

        functions: list[FunctionInfo] = []
        view = lexical_perl_view(content)
        lines = view.text.split('\n')  # line-model: LF physical Perl lines; prefix headers and whitespace/brace scanning tolerate trailing CR
        lexical_rows: set[int] = set()
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith('#'):
                continue
            m = self._SUB_RE.match(line)
            if not m:
                # New lexical declarations need a closed noncode view and a
                # body opener on this same bounded physical header row.
                if view.reasons or len(line) > self._LEXICAL_SUB_LINE_CAP:
                    continue
                m = self._LEXICAL_SUB_RE.match(line)
                if not m:
                    continue
                lexical_rows.add(i + 1)
            name = m.group(1)
            # Forward declarations (``sub name;``) carry no body.
            rest = line[m.end():].lstrip()
            # A spaced package separator continues this ordinary declaration's
            # name; it must not mint a shorter physical subroutine identity.
            if i + 1 not in lexical_rows and rest.startswith('::'):
                continue
            if i + 1 not in lexical_rows:
                declaration_tail = rest
                if rest.startswith('('):
                    prototype_end = rest.find(')')
                    if (prototype_end >= 1
                            and not any(char in rest[1:prototype_end] for char in '({}')):
                        declaration_tail = rest[prototype_end + 1:].lstrip()
                if declaration_tail.startswith(';'):
                    continue
            functions.append(FunctionInfo(
                name=name,
                line_start=i + 1,
                line_end=None,
                signature=f"sub {name}",
            ))
        _fill_hash_brace_ends(lines, functions)
        # Do not let a bodyless/unterminated new header acquire an unknown span.
        return [function for function in functions
                if function.line_start not in lexical_rows or function.line_end is not None]


class ShellExtractor:
    """Extract physical shell headers with bounded brace/subshell ownership."""

    _NAME = r'[A-Za-z_][\w.-]*+(?:::[A-Za-z_][\w.-]*+)*'
    _POSIX_RE = re.compile(r'^[ \t]*+(' + _NAME + r')[ \t]*+\([ \t]*+\)')
    _BASH_RE = re.compile(r'^[ \t]*+function[ \t]++(' + _NAME + r')(?=$|[ \t(])[ \t]*+(?:\([ \t]*+\))?')

    def extract(self, filepath: str, content: str) -> list[FunctionInfo]:
        functions, _ = self.extract_with_limitations(filepath, content)
        return functions

    def extract_with_limitations(
        self, _filepath: str, content: str,
    ) -> tuple[list[FunctionInfo], tuple[str, ...]]:
        from .shell_lexical import literal_shell_view, shell_body_ends

        view = literal_shell_view(content)
        headers: list[tuple[int, str, int]] = []
        offset = 0
        for i, line in enumerate(view.text.split('\n')):  # line-model: preserve CR bytes in character offsets into the same shell view; header matching is prefix-only
            match = self._BASH_RE.match(line) or self._POSIX_RE.match(line)
            if match:
                headers.append((i, match.group(1), offset + match.end()))
            offset += len(line) + 1
        ends, body_reasons = shell_body_ends(
            view.text, [(i, end) for i, _, end in headers], original=content)
        functions = [FunctionInfo(name=name, line_start=i + 1, line_end=ends[i],
                                  signature=f"{name}()") for i, name, _ in headers]
        return functions, tuple(sorted(set(view.reasons + body_reasons)))


class ObjCExtractor:
    """Bounded physical Objective-C headers plus same-file plain C units.

    Full selector/container observations are display context only. Methods keep
    their first selector token as the review name and never acquire semantic
    namespace, class or dispatch authority from this fallback.
    """

    _SIGNATURE_CAP = 512
    _SIGNATURE_TRUNCATION = " … [truncated]"
    _BODY_EVENT_CAP = 200000
    _BODY_DEPTH_CAP = 4096

    def extract(self, filepath: str, content: str) -> list[FunctionInfo]:
        functions, _ = self.extract_with_limitations(filepath, content)
        return functions

    def extract_with_limitations(
        self, filepath: str, content: str,
    ) -> tuple[list[FunctionInfo], tuple[str, ...]]:
        from core.source.strip import blank_c_noncode
        from .objc_headers import ObjCHeaderLimits, recognise_objc_headers

        limits = ObjCHeaderLimits()
        if len(content) > limits.source_chars:
            return [], ("objc-header-source-limit",)
        # Bound line-list and offset-index amplification before blanking or
        # either plain-C pass; a small newline flood is still hostile input.
        if content.count("\n") + 1 > limits.physical_lines:
            return [], ("objc-header-line-limit",)
        code = blank_c_noncode(content)
        lines = code.split("\n")  # line-model: raw blanked-source character offsets must retain CR bytes for ObjC header/brace joins
        line_offsets = []
        offset = 0
        for line in lines:
            line_offsets.append(offset)
            offset += len(line) + 1
        plain_code_functions = CExtractor().extract(filepath, code)
        c_starts = sorted(line_offsets[fn.line_start - 1] for fn in plain_code_functions)
        result = recognise_objc_headers(code, c_function_starts=c_starts, limits=limits)
        losses = set(result.losses)
        # Match the recogniser's exact opening brace, rather than a brace in a
        # complex return/parameter type on the same physical header line.
        endings: dict[int, int] = {}
        stack: list[int] = []
        for count, event in enumerate(re.finditer(r"[{}]", code)):
            if count >= self._BODY_EVENT_CAP or len(stack) >= self._BODY_DEPTH_CAP:
                losses.add("objc-body-work-limit")
                break
            if event.group() == "{":
                stack.append(event.start())
            elif stack:
                endings[stack.pop()] = event.start()
        functions: list[FunctionInfo] = []
        for header in result.headers:
            start, end = header.header_start, header.brace_offset
            while end > start and content[end - 1].isspace():
                end -= 1
            if end - start > self._SIGNATURE_CAP:
                prefix = self._SIGNATURE_CAP - len(self._SIGNATURE_TRUNCATION)
                signature = content[start:start + prefix] + self._SIGNATURE_TRUNCATION
            else:
                signature = content[start:end]
            closing = endings.get(header.brace_offset)
            display = {"objc_selector": header.selector, "objc_method_kind": header.kind}
            if header.container_display:
                display["objc_container"] = header.container_display
            functions.append(FunctionInfo(
                name=header.name, line_start=header.line_start,
                line_end=bisect.bisect_right(line_offsets, closing) if closing is not None else None,
                signature=signature, display_context=display,
            ))
        method_headers = {(fn.name, fn.line_start) for fn in functions}
        admitted = {(fn.name, fn.line_start) for fn in plain_code_functions}
        functions.extend(fn for fn in CExtractor().extract(filepath, content)
                         if (fn.name, fn.line_start) not in method_headers
                         and (fn.name, fn.line_start) in admitted)
        functions.sort(key=lambda fn: fn.line_start)
        return functions, tuple(sorted(losses))


class AsmExtractor:
    """Extract assembly routines: column-0 labels as reviewable units.

    A label's span runs to the line before the next label (or EOF).
    Local labels (``.L*``, numeric) are skipped. Labels declared
    ``.globl`` / ``.global`` / ``global`` (GAS / NASM) get exported
    visibility so reachability treats them as entry candidates.
    """

    _LABEL_RE = re.compile(r'^([A-Za-z_][\w.$]*):')
    # ``.globl`` / ``.global`` (GAS) and ``global`` (NASM) declare
    # export. ``.type`` deliberately NOT included: GAS emits
    # ``.type sym, @function`` for file-local symbols too, so matching
    # it marked every typed local label exported.
    # Horizontal-only indent — the MULTILINE ^\s* idiom is
    # quadratic on blank-line runs in scanned asm.
    _GLOBL_RE = re.compile(
        r'(?m)^[^\S\n]*(?:\.globa?l|global)[ \t]+([^\r\n]*)'
    )

    _EXPORTED_NAME_RE = re.compile(r'[A-Za-z_][\w.$]*')

    _EXPORT_LIST_RE = re.compile(r'^[ \t]*(\.globa?l|global)[ \t]++(.*)$')
    _EXPORT_SYMBOL_RE = re.compile(r'[A-Za-z_][\w.$]*')
    _MAX_EXPORT_LIST_LINE = 16 * 1024
    _MAX_EXPORT_LIST_NAMES = 256

    def extract(self, _filepath: str, content: str) -> list[FunctionInfo]:
        lines = content.split('\n')  # line-model: byte-decoded inventory content; per-line matchers are prefix-anchored or strip()-normalised
        exported: set[str] = set()
        for declaration in self._GLOBL_RE.findall(content):
            # Keep the original first-symbol protocol for unsupported lists.
            # Additional names must pass the bounded complete-list check below.
            first = self._EXPORTED_NAME_RE.match(declaration)
            if first is not None:
                exported.add(first.group(0))
        # No multiline literal/block-comment lexer is added by this capability.
        # Such files retain only the original first-symbol protocol.
        list_subset = not any(token in content for token in ('"', "'", '/*', '*/'))
        labels: list[tuple] = []  # (name, 0-based line index)
        for i, line in enumerate(lines):
            # Extend the legacy first-symbol contract only for a complete,
            # bounded simple list. Unsupported suffixes retain legacy behavior.
            declaration = (self._EXPORT_LIST_RE.match(line)
                           if list_subset and len(line) <= self._MAX_EXPORT_LIST_LINE else None)
            if declaration is not None:
                directive, tail = declaration.groups()
                for marker in (';', '#', '//'):
                    tail = tail.partition(marker)[0]
                names = [name.strip(" \t\r") for name in tail.split(',')]
                if directive == 'global':
                    # NASM function annotations describe the same declared name.
                    names = [name.removesuffix(':function') for name in names]
                if (2 <= len(names) <= self._MAX_EXPORT_LIST_NAMES
                        and all(self._EXPORT_SYMBOL_RE.fullmatch(name) for name in names)):
                    exported.update(names)
            m = self._LABEL_RE.match(line)
            if not m:
                continue
            name = m.group(1)
            if name.startswith('.L'):
                continue  # local label — control flow, not a routine
            labels.append((name, i))
        functions: list[FunctionInfo] = []
        for idx, (name, i) in enumerate(labels):
            end = labels[idx + 1][1] if idx + 1 < len(labels) else len(lines)
            functions.append(FunctionInfo(
                name=name,
                line_start=i + 1,
                line_end=max(i + 1, end),
                metadata=FunctionMetadata(
                    visibility="exported" if name in exported else None,
                ),
            ))
        return functions


class GitHubWorkflowExtractor:
    """Extract reviewable units from GitHub workflow YAML.

    Jobs (``jobs.<id>``) become items named ``job:<id>``; steps with a
    ``run:`` script (the command-injection surface — ``${{ }}``
    interpolation into shell) become nested items named
    ``job:<id>.step-<n>``. Indentation-based scan, not a YAML parser —
    workflows are regular enough, and this keeps the extractor
    dependency-free with exact line spans.

    Non-workflow YAML (no top-level ``jobs:`` block) yields nothing;
    the inventory builder records those files as excluded instead.
    """

    _JOBS_RE = re.compile(r'^jobs:\s*(?:#.*)?$')
    _KEY_RE = re.compile(r'^(\s+)([A-Za-z_][\w.-]*):')
    _STEPS_RE = re.compile(r'^(\s+)steps:\s*(?:#.*)?$')
    _STEP_ITEM_RE = re.compile(r'^(\s+)-\s')
    # Horizontal-only indent (see _GLOBL_RE).
    _RUN_RE = re.compile(r'(?m)^[^\S\n]+(?:-\s+)?run:')

    def extract(self, _filepath: str, content: str) -> list[CodeItem]:
        lines = content.split('\n')  # line-model: byte-decoded inventory content; matcher tails (\s*/.*) tolerate \r
        jobs_start = None
        for i, line in enumerate(lines):
            if self._JOBS_RE.match(line):
                jobs_start = i
                break
        if jobs_start is None:
            return []

        # First-level keys under jobs: are the job ids.
        items: list[CodeItem] = []
        job_indent = None
        jobs: list[tuple] = []  # (job_id, 0-based start line)
        end_of_jobs = len(lines)
        for i in range(jobs_start + 1, len(lines)):
            line = lines[i]
            if not line.strip() or line.lstrip().startswith('#'):
                continue
            if not line[0].isspace():
                end_of_jobs = i  # next top-level key — jobs block over
                break
            m = self._KEY_RE.match(line)
            if not m:
                continue
            indent = len(m.group(1))
            if job_indent is None:
                job_indent = indent
            if indent == job_indent:
                jobs.append((m.group(2), i))

        for idx, (job_id, start) in enumerate(jobs):
            end = jobs[idx + 1][1] if idx + 1 < len(jobs) else end_of_jobs
            # Trim trailing blank lines from the span.
            while end - 1 > start and not lines[end - 1].strip():
                end -= 1
            items.append(CodeItem(
                name=f"job:{job_id}",
                kind=KIND_FUNCTION,
                line_start=start + 1,
                line_end=end,
            ))
            items.extend(self._extract_run_steps(lines, job_id, start, end))
        return items

    def _extract_run_steps(self, lines: list[str], job_id: str,
                           start: int, end: int) -> list[CodeItem]:
        """Steps carrying a ``run:`` script within lines[start:end]."""
        steps: list[int] = []  # (0-based start line)
        step_indent = None
        in_steps = False
        for i in range(start + 1, end):
            line = lines[i]
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if self._STEPS_RE.match(line):
                in_steps = True
                step_indent = None
                continue
            if not in_steps:
                continue
            m = self._STEP_ITEM_RE.match(line)
            if step_indent is not None:
                indent = len(line) - len(line.lstrip(" \t"))
                if indent < step_indent or (indent == step_indent and m is None):
                    break  # A meaningful sibling ended this steps sequence.
            if m:
                indent = len(m.group(1))
                if step_indent is None:
                    step_indent = indent
                if indent == step_indent:
                    steps.append(i)

        out: list[CodeItem] = []
        for idx, s in enumerate(steps):
            e = steps[idx + 1] if idx + 1 < len(steps) else end
            while e - 1 > s and not lines[e - 1].strip():
                e -= 1
            # A step's run key belongs to its own mapping column. Nested
            # action inputs or block-scalar text named run are not scripts.
            header = lines[s]
            dash = self._STEP_ITEM_RE.match(header)
            if dash is None:
                continue
            after_dash = len(dash.group(1)) + 1
            first_key = header[after_dash:].lstrip(" \t")
            key_column = len(header) - len(first_key)
            has_run = first_key.startswith("run:")
            for row in lines[s + 1:e]:
                key = row.lstrip(" \t")
                if not key.strip() or key.startswith("#"):
                    continue
                if len(row) - len(key) < key_column:
                    break  # A meaningful dedent ended this step's own mapping.
                if len(row) - len(key) == key_column and key.startswith("run:"):
                    has_run = True
                    break
            if not has_run:
                continue
            out.append(CodeItem(
                name=f"job:{job_id}.step-{idx + 1}",
                kind=KIND_FUNCTION,
                line_start=s + 1,
                line_end=e,
            ))
        return out


class GenericExtractor:
    """Generic fallback extractor using common patterns.

    Keyword alternation covers the ``<keyword> name(`` definition shape
    across the languages that route here when no grammar and no
    dedicated regex extractor exist: ``fun`` is Kotlin (without it a
    grammar-less host inventoried whole Kotlin codebases as
    interstitial-only — zero functions), ``fn`` Rust, ``func``
    Go/Swift, ``def`` Python/Scala. Definitions whose name is not
    directly followed by ``(`` (Kotlin extension/generic functions,
    paren-less Ruby defs — Ruby has its own extractor below) are still
    missed; the builder records a per-language limitation when a
    language falls back here.
    """

    PATTERNS: ClassVar[list[str]] = [
        r'(?:function|func|fun|fn|def|sub)\s+(\w+)\s*\(',
        # Modifier keywords are gated with their own trailing
        # whitespace: the earlier optional-keyword spelling put bare
        # `\s*` runs between three optional atoms, and a long
        # whitespace run that fails the structural tail backtracked
        # every split of that run (worse than cubic on a planted
        # line).  A glued modifier (``publicstatic``) still matches —
        # the plain ``\w+`` type token absorbs it — and the captured
        # name group is unchanged for every input.
        r'(?:(?:public|private|protected)\s+)?(?:static\s+)?'
        # \b-pinned type token and bounded params: same rationale
        # as the JS table above (planted heads / mid-word starts).
        r'\b\w+\s+(\w+)\s*\([^)]{0,1000}\)\s*\{',
    ]

    # Only explicit C# paths give new its construction-keyword meaning.
    # Other generic lanes (including C .inc) can use new as a type name.
    # @new is an escaped C# type; await/yield can be contextual type names.
    # Keep every capture and the leading word boundary of the legacy pattern.
    _CS_BRACE_PATTERN: ClassVar[str] = PATTERNS[1].replace(
        r'\b\w+', r'\b(?!(?<!@)new\b)\w+', 1,
    )

    # Allman-brace variant of PATTERNS[1]: C# convention (and common
    # C-family style in the `.inc` lane) puts the opening brace on
    # the line BELOW the signature, so the same-line ``\)\s*\{`` tail
    # never sees it — a grammar-less host extracted ZERO methods from
    # idiomatic C#. This head matches a signature that ENDS at the
    # ``)`` (horizontal whitespace only — a trailing ``;``/``=>``
    # body stays out), and ``extract`` confirms the next non-blank
    # line opens a brace block before minting an item. The negative
    # lookahead on the type token keeps expression heads out:
    # ``= new Foo(...)`` object initialisers and ``return Foo(...)``
    # calls are the two shapes that otherwise satisfy
    # "word word ( ... )" at end of line with a ``{`` below.
    _ALLMAN_HEAD: ClassVar[re.Pattern] = re.compile(
        r'(?:(?:public|private|protected)\s+)?(?:static\s+)?'
        r'\b(?!new\b|return\b|throw\b|await\b|yield\b|case\b)'
        r'\w+[ \t]+(\w+)[ \t]*\([^)]{0,1000}\)[ \t]*$',
    )

    # Blank lines tolerated between an Allman signature and its
    # opening brace. Real style puts the brace directly below; the
    # allowance is for stray whitespace, not for scanning far ahead.
    _ALLMAN_BRACE_LOOKAHEAD = 2

    # Same per-line bound as the JS extractor (which shares the
    # brace-and-paren pattern shape): real source lines routed to the
    # generic fallback are far shorter, and an unbounded line lets a
    # single planted multi-kilobyte line dominate the scan.  Raising
    # the cap admits longer minified/generated lines at linear cost;
    # lowering it starts dropping legitimate long declarations.
    _MAX_LINE = 16 * 1024

    # Control-flow words that PATTERNS[1]'s "word before `(`" capture
    # picks out of statement HEADERS rather than definitions:
    # `} else if (x) {` captures `if` (demonstrated end-to-end on the
    # `.inc` residual lane), `return when (x) {` captures `when`
    # (Kotlin). This lane is language-AGNOSTIC, so the C/C++
    # RESERVED_WORDS vocabulary deliberately stays out.
    #
    # Membership criterion (churn-prone limit — both directions):
    #  * BELONGS: parenthesised-statement-header keywords reserved
    #    across the C-syntax languages this fallback can receive
    #    (C-family includes, C#, PHP, Java, JS, Kotlin, Swift when
    #    grammar-less) — words that head `kw (…) {` and cannot name a
    #    function there.
    #  * NEVER: the rest of the C/C++ reserved vocabulary — words that
    #    are ordinary identifiers in generic-lane languages
    #    (`template`, `restrict`, `typename` are legal C#/PHP/Java
    #    method names and must keep extracting).
    _CONTROL_FLOW_NAMES: ClassVar[frozenset[str]] = frozenset({
        'if', 'else', 'elseif', 'while', 'for', 'foreach',
        'switch', 'do', 'catch', 'when',
    })

    # Optional C#-only raw escaped method declarations. This deliberately
    # reuses the C-style lexical subset mask, never a new C# lexer/type binder.
    _CS_ESCAPED_SOURCE_CAP = 65536
    _CS_ESCAPED_TYPE = (
        r"\b(?!(?<!@)(?:new|return|throw|public|private|protected|internal|static|"
        r"abstract|sealed|virtual|override|extern|unsafe|readonly|volatile|const|"
        r"event|class|struct|interface|enum|namespace|record|delegate|ref|out|in|"
        r"params|this|base|if|else|while|for|foreach|switch|case|default|try|catch|"
        r"finally|using|lock|fixed|checked|unchecked|goto|break|continue)\b)\w+"
    )
    _CS_ESCAPED_BRACE_PATTERN = (
        r"(?:(?:public|private|protected)\s+)?(?:static\s+)?"
        + _CS_ESCAPED_TYPE
        + r"[ \t]+(@[A-Za-z_][A-Za-z0-9_]{0,127})[ \t]*\([^)]{0,1000}\)[ \t]*\{"
    )
    _CS_ESCAPED_ALLMAN_HEAD = (
        r"(?:(?:public|private|protected)\s+)?(?:static\s+)?"
        + _CS_ESCAPED_TYPE
        + r"[ \t]+(@[A-Za-z_][A-Za-z0-9_]{0,127})[ \t]*\([^)]{0,1000}\)[ \t]*$"
    )

    # Optional C# expression-body declarations, restricted to primitive typed
    # parameters and a short literal/name arithmetic expression. These remain
    # header-only observations, without inferred body end or member identity.
    _CS_EXPR_TYPE = r"(?:bool|byte|sbyte|short|ushort|int|uint|long|ulong|char|float|double|decimal|string|object)"
    _CS_EXPR_IDENT = r"[A-Za-z_][A-Za-z0-9_]{0,127}"
    _CS_EXPR_PARAM = _CS_EXPR_TYPE + r"[ \t]+" + _CS_EXPR_IDENT
    _CS_EXPR_ATOM = r"(?:[+-]?[0-9]{1,32}|[A-Za-z_][A-Za-z0-9_]{0,127})"
    _CS_EXPR_HEAD = re.compile(
        r"^[ \t]*(?:(?:public|private|protected|internal|static|virtual|override|sealed|new|unsafe)[ \t]+){0,8}"
        + _CS_EXPR_TYPE + r"[ \t]+(?P<name>" + _CS_EXPR_IDENT + r")[ \t]*\("
        r"(?:[ \t]*" + _CS_EXPR_PARAM + r"(?:[ \t]*,[ \t]*" + _CS_EXPR_PARAM + r"){0,7})?"
        r"[ \t]*\)[ \t]*=>[ \t]*" + _CS_EXPR_ATOM
        + r"(?:[ \t]*[+*/%\-][ \t]*" + _CS_EXPR_ATOM + r"){0,7}[ \t]*;[ \t]*$"
    )

    @classmethod
    def _expression_csharp_methods(cls, content: str) -> list[FunctionInfo]:
        if (len(content) > cls._CS_ESCAPED_SOURCE_CAP
                or any(marker in content for marker in ('@"', '$"', '"""', "\\u", "\\U"))):
            return []
        masked = _java_regex_code_mask(content)
        if masked is None:
            return []
        lines = split_lines(masked)
        if any(line.lstrip().startswith("#") for line in lines):
            return []
        found = []
        for i, line in enumerate(lines, 1):
            if len(line) > 4096:
                continue
            match = cls._CS_EXPR_HEAD.match(line)
            if match is None or match.group("name") in cls._CONTROL_FLOW_NAMES:
                continue
            found.append(FunctionInfo(name=match.group("name"), line_start=i))
        return found

    # Optional C# tuple-return headers: a closed primitive type-list only,
    # never a tuple expression/type binder or a replacement for the grammar.
    _CS_TUPLE_ELEMENT = (
        r"(?:bool|byte|sbyte|short|ushort|int|uint|long|ulong|char|float|double|decimal|string|object)"
        r"(?:[ \t]+[A-Za-z_][A-Za-z0-9_]{0,127})?"
    )
    _CS_TUPLE_HEAD = re.compile(
        r"^[ \t]*(?:(?:public|private|protected|internal|static|virtual|override|sealed|new|unsafe)[ \t]+){0,8}"
        r"\((?P<elements>" + _CS_TUPLE_ELEMENT
        + r"(?:[ \t]*,[ \t]*" + _CS_TUPLE_ELEMENT + r"){1,3})\)"
        r"[ \t]+(?P<name>[A-Za-z_][A-Za-z0-9_]{0,127})[ \t]*"
        r"\([^(){};=\n]{0,1000}\)[ \t]*(?:(?P<brace>\{)|$)"
    )

    @classmethod
    def _tuple_csharp_methods(cls, content: str) -> list[FunctionInfo]:
        if (len(content) > cls._CS_ESCAPED_SOURCE_CAP
                or any(marker in content for marker in ('@"', '$"', '"""', "\\u", "\\U"))):
            return []
        masked = _java_regex_code_mask(content)
        if masked is None:
            return []
        lines = split_lines(masked)
        if any(line.lstrip().startswith("#") for line in lines):
            return []
        found = []
        for i, line in enumerate(lines, 1):
            if len(line) > cls._MAX_LINE:
                continue
            match = cls._CS_TUPLE_HEAD.match(line)
            if match is None or match.group("name") in cls._CONTROL_FLOW_NAMES:
                continue
            # Repeated explicit element names are not an admitted tuple type.
            names = [words[1] for element in match.group("elements").split(",")
                     if len(words := element.split()) == 2]
            if len(names) != len(set(names)):
                continue
            if match.group("brace") is None:
                j = i
                stop = min(len(lines), i + 1 + cls._ALLMAN_BRACE_LOOKAHEAD)
                while j < stop and not lines[j].strip():
                    j += 1
                if j >= stop or not lines[j].lstrip().startswith("{"):
                    continue
            found.append(FunctionInfo(name=match.group("name"), line_start=i))
        return found

    @classmethod
    def _escaped_csharp_methods(cls, content: str) -> list[FunctionInfo]:
        if (len(content) > cls._CS_ESCAPED_SOURCE_CAP or "@" not in content
                or any(marker in content for marker in ('@"', '$"', '"""', "\\u", "\\U"))):
            return []
        # Ordinary C-style comments/quoted literals share this exact-offset
        # mask. C# verbatim/raw/interpolated/preprocessed contexts decline.
        masked = _java_regex_code_mask(content)
        if masked is None:
            return []
        lines = split_lines(masked)
        if any(line.lstrip().startswith("#") for line in lines):
            return []
        found = []
        for i, line in enumerate(lines, 1):
            if len(line) > cls._MAX_LINE:
                continue
            for match in re.finditer(cls._CS_ESCAPED_BRACE_PATTERN, line):
                found.append(FunctionInfo(name=match.group(1), line_start=i))
            allman_match = re.search(cls._CS_ESCAPED_ALLMAN_HEAD, line)
            if allman_match is None:
                continue
            j = i
            stop = min(len(lines), i + 1 + cls._ALLMAN_BRACE_LOOKAHEAD)
            while j < stop and not lines[j].strip():
                j += 1
            if j < stop and lines[j].lstrip().startswith("{"):
                found.append(FunctionInfo(name=allman_match.group(1), line_start=i))
        return found

    # Closed Kotlin type-parameter headers; raw declaration observations only.
    _KT_GENERIC_IDENT = r"[A-Za-z_][A-Za-z0-9_]{0,127}"
    _KT_GENERIC_LAYOUT = r"[ \t\r\n]*+"
    _KT_GENERIC_PARAM = (_KT_GENERIC_IDENT + _KT_GENERIC_LAYOUT + r":"
                         + _KT_GENERIC_LAYOUT + _KT_GENERIC_IDENT)
    _KT_GENERIC_HEAD = re.compile(
        r"^[ \t]*+(?:(?:public|private|internal|protected|suspend|inline|tailrec|"
        r"operator|infix|override|open|final)[ \t]++){0,8}fun[ \t]++"
        r"(?P<generic><" + _KT_GENERIC_LAYOUT + r"(?P<typeparams>"
        + _KT_GENERIC_IDENT + r"(?:" + _KT_GENERIC_LAYOUT + r","
        + _KT_GENERIC_LAYOUT + _KT_GENERIC_IDENT + r"){0,3})"
        + _KT_GENERIC_LAYOUT + r">)" + _KT_GENERIC_LAYOUT
        + r"(?P<name>" + _KT_GENERIC_IDENT + r")[ \t\r\n]*+\("
        + _KT_GENERIC_LAYOUT + r"(?P<parameters>(?:" + _KT_GENERIC_PARAM
        + r"(?:" + _KT_GENERIC_LAYOUT + r"," + _KT_GENERIC_LAYOUT
        + _KT_GENERIC_PARAM + r"){0,7})?)" + _KT_GENERIC_LAYOUT + r"\)"
        + _KT_GENERIC_LAYOUT + r"(?::" + _KT_GENERIC_LAYOUT
        + r"(?P<returns>" + _KT_GENERIC_IDENT + r")"
        + _KT_GENERIC_LAYOUT + r")?\{", re.MULTILINE,
    )
    _KT_GENERIC_RESERVED = frozenset({
        "fun", "class", "interface", "object", "typealias", "val", "var",
        "when", "if", "else", "while", "for", "do", "return", "throw",
        "break", "continue", "in", "is", "as", "this", "super", "null",
        "true", "false", "package", "import", "try", "catch", "finally",
        "constructor", "init", "where", "reified",
    })

    @classmethod
    def _generic_kotlin_functions(cls, content: str) -> list[FunctionInfo]:
        # Ordinary C-style literals/line comments only. All code angles must
        # belong to these exact type-parameter tokens: XML, constraints and
        # other generic type/call syntax remain outside this optional route.
        if (len(content) > 65536
                or any(marker in content for marker in ('$', '"""', '/*', '`', "\\u", "\\U"))
                or any(ord(char) not in (9, 10, 13) and not 32 <= ord(char) <= 126
                       for char in content)):
            return []
        masked = _java_regex_code_mask(content)
        if masked is None or any(line.lstrip().startswith("#") for line in split_lines(masked)):
            return []
        angles = list(masked)
        found = []
        for match in cls._KT_GENERIC_HEAD.finditer(masked):
            if match.end() - match.start() > 4096 or match.group(0).count("\n") > 15:
                return []
            type_names = [name.strip() for name in match.group("typeparams").split(",")]
            params = [part.strip().split(":") for part in match.group("parameters").split(",")
                      if part.strip()]
            parameter_names = [parts[0].strip() for parts in params]
            tokens = [match.group("name"), *type_names, *parameter_names,
                      *(parts[1].strip() for parts in params)]
            if match.group("returns") is not None:
                tokens.append(match.group("returns"))
            if (len(type_names) != len(set(type_names))
                    or len(parameter_names) != len(set(parameter_names))
                    or any(token in cls._KT_GENERIC_RESERVED for token in tokens)
                    or content[match.start("name"):match.end("name")] != match.group("name")):
                return []
            angles[match.start("generic")] = " "
            angles[match.end("generic") - 1] = " "
            found.append(FunctionInfo(name=match.group("name"),
                                      line_start=masked.count("\n", 0, match.start()) + 1))
        if any(char in "<>" for char in angles):
            return []
        return found

    # Simple receiver-bearing Kotlin declarations, not receiver/type binding.
    _KT_EXTENSION_IDENT = r"[A-Za-z_][A-Za-z0-9_]{0,127}"
    _KT_EXTENSION_PARAM = (_KT_EXTENSION_IDENT + r"[ \t]*:[ \t]*"
                           + _KT_EXTENSION_IDENT)
    _KT_EXTENSION_HEAD = re.compile(
        r"^[ \t]*+(?:(?:public|private|internal|protected|suspend|inline|tailrec|"
        r"operator|infix|override|open|final)[ \t]++){0,8}fun[ \t]++"
        + _KT_EXTENSION_IDENT + r"\.(?P<name>" + _KT_EXTENSION_IDENT + r")[ \t]*+\("
        r"[ \t]*+(?:" + _KT_EXTENSION_PARAM + r"(?:[ \t]*+,[ \t]*+"
        + _KT_EXTENSION_PARAM + r"){0,7})?[ \t]*+\)[ \t]*+"
        r"(?::[ \t]*+" + _KT_EXTENSION_IDENT + r"[ \t]*+)?\{"
    )

    @classmethod
    def _extension_kotlin_functions(cls, content: str) -> list[FunctionInfo]:
        # Same deliberately limited quoted-string/line-comment seam as the
        # backtick route. No nested comments, interpolation/raw strings or
        # escaped/generic types are given new declaration authority.
        if (len(content) > 65536
                or any(marker in content for marker in ('$', '"""', '/*', '<', '`', "\\u", "\\U"))):
            return []
        masked = _java_regex_code_mask(content)
        if masked is None:
            return []
        lines = split_lines(masked)
        if any(line.lstrip().startswith("#") for line in lines):
            return []
        found = []
        for i, line in enumerate(lines, 1):
            if len(line) > 4096:
                continue
            match = cls._KT_EXTENSION_HEAD.match(line)
            if match is None or match.group("name") in cls._CONTROL_FLOW_NAMES:
                continue
            found.append(FunctionInfo(name=match.group("name"), line_start=i))
        return found

    _KT_BACKTICK_HEAD = re.compile(
        r'^[ \t]*(?:(?:public|private|internal|protected|suspend|inline|tailrec|'
        r'operator|infix|override|open|final|external)[ \t]+){0,8}fun[ \t]+'
        r'(`[A-Za-z_][A-Za-z0-9_ ]{0,126}[A-Za-z0-9_]`|`[A-Za-z_]`)[ \t]*'
        r'\([^)]{0,1000}\)[ \t]*(?::[ \t]*[A-Za-z_][A-Za-z0-9_.?]{0,127}[ \t]*)?\{'
    )

    @classmethod
    def _backtick_kotlin_functions(cls, content: str) -> list[FunctionInfo]:
        # Reuse only the shared ordinary quoted-string/line-comment subset.
        # Kotlin interpolation, raw strings and nested block comments are
        # outside this admission; this is not a Kotlin lexer or name binder.
        if (len(content) > 65536 or "`" not in content
                or any(marker in content for marker in ('$', '\"\"\"', '/*', '<', "\\u", "\\U"))):
            return []
        masked = _java_regex_code_mask(content)
        if masked is None:
            return []
        lines = split_lines(masked)
        if any(line.lstrip().startswith("#") for line in lines):
            return []
        found = []
        for i, line in enumerate(lines, 1):
            if "`" not in line:
                continue
            if len(line) > cls._MAX_LINE:
                return []
            match = cls._KT_BACKTICK_HEAD.match(line)
            if match is None:
                return []
            # Every code-context backtick must belong to this exact closed
            # declaration name. Calls/imports/other escaped names decline.
            if any(char == "`" for char in line[:match.start(1)] + line[match.end(1):]):
                return []
            found.append(FunctionInfo(name=match.group(1), line_start=i))
        return found

    _RUST_RAW_FN_HEAD = re.compile(
        r'^[ \t]*+(?:pub[ \t]++)?(?:async[ \t]++)?fn[ \t]++'
        r'(r\#[A-Za-z_][A-Za-z0-9_]{0,127})[ \t]*+'
        r'\([ \t]*+(?:[A-Za-z_][A-Za-z0-9_]{0,127}[ \t]*+:[ \t]*+'
        r'[A-Za-z_][A-Za-z0-9_]{0,127}[ \t]*+'
        r'(?:,[ \t]*+[A-Za-z_][A-Za-z0-9_]{0,127}[ \t]*+:[ \t]*+'
        r'[A-Za-z_][A-Za-z0-9_]{0,127}[ \t]*+)*)?\)[ \t]*+'
        r'(?:->[ \t]*+[A-Za-z_][A-Za-z0-9_]{0,127}[ \t]*+)?\{'
    )

    @classmethod
    def _raw_rust_functions(cls, content: str) -> list[FunctionInfo]:
        # Only a deliberately closed Rust source subset is shared with the
        # existing line-comment mask. No quote/raw-string, lifetime, escape,
        # nested block-comment or attribute lexer is inferred from Java.
        if (len(content) > 65536 or "r#" not in content
                or any(marker in content for marker in ('"', "'", "/*", "\\"))):
            return []
        masked = _java_regex_code_mask(content)
        if masked is None:
            return []
        # Unexpanded macro token trees are not declarations. Decline this
        # optional route for visible macro contexts rather than expand them.
        # A code bang also conservatively excludes ordinary negation here.
        if "!" in masked or re.search(r"\b(?:macro|macro_rules)\b", masked):
            return []
        found = []
        for i, line in enumerate(split_lines(masked), 1):
            if "#" not in line:
                continue
            if len(line) > cls._MAX_LINE:
                return []
            match = cls._RUST_RAW_FN_HEAD.match(line)
            if (match is None or match.end() - match.start() > 4096
                    or match.group(1)[2:] in {"self", "Self", "super", "crate", "_"}):
                return []
            # Every code-context # must be the exact raw declaration token.
            # Attributes, calls and other raw identifiers remain unsupported.
            if "#" in line[:match.start(1)] + line[match.end(1):]:
                return []
            found.append(FunctionInfo(name=match.group(1), line_start=i))
        return found

    _SCALA_SYMBOLIC_HEAD = re.compile(
        r'^[ \t]*+(?:(?:private|protected|override|final|implicit|inline|transparent|'
        r'infix)[ \t]++){0,8}def[ \t]++'
        r'([!%&*+\-:=>?^|~]{1,16})[ \t]*+'
        r'\([ \t]*+(?:[A-Za-z_][A-Za-z0-9_]{0,127}[ \t]*+:[ \t]*+'
        r'[A-Za-z_][A-Za-z0-9_.]{0,127}[ \t]*+'
        r'(?:,[ \t]*+[A-Za-z_][A-Za-z0-9_]{0,127}[ \t]*+:[ \t]*+'
        r'[A-Za-z_][A-Za-z0-9_.]{0,127}[ \t]*+)*)?\)[ \t]*+'
        r':[ \t]*+[A-Za-z_][A-Za-z0-9_.]{0,127}[ \t]*+=[ \t]*+(?=\S)'
    )

    @classmethod
    def _symbolic_scala_functions(cls, content: str) -> list[FunctionInfo]:
        # Only ordinary line comments are shared with the existing mask.
        # Scala nested comments, XML, interpolation, quotes and escaped names
        # are explicitly outside this optional declaration-header domain.
        if (len(content) > 65536
                or any(marker in content for marker in ('"', "'", "`", "$", "/*", "<", "\\"))):
            return []
        masked = _java_regex_code_mask(content)
        if masked is None:
            return []
        found = []
        for i, line in enumerate(split_lines(masked), 1):
            if len(line) > cls._MAX_LINE:
                continue
            match = cls._SCALA_SYMBOLIC_HEAD.match(line)
            if (match is None or match.end() > 4096
                    or match.group(1) in {":", "=", "=>", ">:"}):
                continue
            found.append(FunctionInfo(name=match.group(1), line_start=i))
        return found

    @classmethod
    def _csharp_comment_header_lines(cls, content: str) -> list[str] | None:
        """Optional legacy-header comment filter, never a general C# lexer.

        Only complete ASCII code/comment source is admitted. Literal,
        escaped-name, preprocessor and incomplete lexical contexts keep the
        entire old legacy input. Physical LF rows/offsets remain identical.
        """
        if (len(content) > 65536
                or any(marker in content for marker in ('"', "'", '`', '@', '$', '\\', '#'))
                or any(ch not in '\t\r\n' and not ' ' <= ch <= '~' for ch in content)):
            return None
        raw_lines = content.split('\n')  # line-model: the check itself accepts one trailing CR
        if any(len(line) > cls._MAX_LINE or '\r' in line.removesuffix('\r')
               for line in raw_lines):
            return None
        # The shared offset mask deliberately tolerates an unfinished block.
        # Prove closure first in this already quote-free ASCII subset. Each
        # comment interval is visited once; EOF line comments are complete.
        pos = 0
        while pos < len(content):
            if content.startswith('//', pos):
                end = content.find('\n', pos + 2)
                if end < 0:
                    break
                pos = end + 1
            elif content.startswith('/*', pos):
                end = content.find('*/', pos + 2)
                if end < 0:
                    return None
                pos = end + 2
            elif content[pos] == '/':
                return None
            else:
                pos += 1
        masked = _java_regex_code_mask(content)
        if masked is None or '/' in masked:
            return None
        return masked.split('\n')  # line-model: the caller drops the CR or matches a prefix

    _CS_CTOR_CLASS = re.compile(
        r'^[ \t]*(?:(?:public|internal|sealed|abstract|partial)[ \t]+){0,4}'
        r'class[ \t]+([A-Za-z_][A-Za-z0-9_]{0,127})[ \t]*\{[ \t]*$'
    )
    _CS_CTOR_HEAD = re.compile(
        r'^[ \t]*([A-Za-z_][A-Za-z0-9_]{0,127})[ \t]*\('
        r'(?:[ \t]*' + _CS_EXPR_PARAM + r'(?:[ \t]*,[ \t]*' + _CS_EXPR_PARAM + r'){0,7})?'
        r'[ \t]*\)[ \t]*\{'
    )
    _CS_CTOR_OTHER_OWNER = re.compile(r'\b(?:class|struct|interface|record|enum|namespace)\b')

    @classmethod
    def _default_csharp_constructors(cls, content: str) -> list[FunctionInfo]:
        """Only a bare constructor directly inside one closed plain class.

        Class-name equality plus direct member depth is source admission,
        never emitted owner/type/visibility metadata or a complete C# parser.
        Existing named/tuple/escaped/expression rows retain seen priority.
        """
        lines = cls._csharp_comment_header_lines(content)
        if lines is None or '<' in content or '>' in content:
            return []
        first = next((i for i, line in enumerate(lines) if line.strip()), None)
        if first is None:
            return []
        header = cls._CS_CTOR_CLASS.match(lines[first].removesuffix("\r"))
        if header is None:
            return []
        owner = header.group(1)
        if owner in cls._CONTROL_FLOW_NAMES:
            return []
        depth = 1
        found: list[FunctionInfo] = []
        closed = False
        fresh_member = True
        member_equal = False
        block_needs_semicolon = False
        for i in range(first + 1, len(lines)):
            line = lines[i]
            if closed:
                if line.strip():
                    return []
                continue
            if cls._CS_CTOR_OTHER_OWNER.search(line):
                return []  # No nested/second owner or namespace guessing.
            if depth == 1 and fresh_member:
                match = cls._CS_CTOR_HEAD.match(line.removesuffix("\r"))
                if match is not None and match.group(1) == owner:
                    if match.end() > 4096 or len(found) >= 128:
                        return []
                    found.append(FunctionInfo(name=owner, line_start=i + 1))
            for col, char in enumerate(line):
                if char == '{':
                    if depth == 1:
                        block_needs_semicolon = member_equal
                        fresh_member = False
                    depth += 1
                elif char == '}':
                    depth -= 1
                    if depth == 1:
                        # A field initializer block is not a complete member
                        # until its semicolon; a method/ctor block can finish.
                        fresh_member = not block_needs_semicolon
                        if fresh_member:
                            member_equal = False
                    if depth == 0:
                        if line[col + 1:].strip():
                            return []
                        closed = True
                        break
                    if depth < 0:
                        return []
                elif depth == 1:
                    if char == ';':
                        fresh_member = True
                        member_equal = False
                    elif not char.isspace():
                        fresh_member = False
                        if char == '=':
                            member_equal = True
        return found if closed and depth == 0 else []

    _PHP_REF_HEAD = re.compile(
        r'^[ \t]*function[ \t]+&[ \t]*([A-Za-z_][A-Za-z0-9_]{0,127})[ \t]*\('
        r'[ \t]*(?:\$[A-Za-z_][A-Za-z0-9_]{0,127}'
        r'(?:[ \t]*,[ \t]*\$[A-Za-z_][A-Za-z0-9_]{0,127}){0,7}[ \t]*)?'
        r'\)[ \t]*\{'
    )
    _PHP_REF_HALT = re.compile(r'(?a)\b__halt_compiler\b', re.IGNORECASE)
    _PHP_REF_RESERVED = frozenset({
        'function', 'fn', 'class', 'interface', 'trait', 'enum', 'namespace',
        'return', 'yield', 'echo', 'print', 'include', 'include_once', 'require',
        'require_once', 'eval', 'isset', 'empty', 'unset', 'list', 'array',
        'match', 'new', 'clone', 'throw', 'try', 'finally', 'global', 'static',
        'public', 'private', 'protected', 'abstract', 'final', 'const',
        'true', 'false', 'null', 'die', 'exit', 'break', 'continue',
    })

    @classmethod
    def _reference_return_php_functions(cls, content: str) -> list[FunctionInfo]:
        """Closed free-function return-by-reference header, not value binding."""
        if (len(content) > 65536
                or any(ch not in '\t\r\n' and not ' ' <= ch <= '~' for ch in content)):
            return []
        tag = len(content) - len(content.lstrip(' \t\r\n'))
        if (not content.startswith('<?php', tag) or tag + 5 >= len(content)
                or content[tag + 5] not in ' \t\r\n'):
            return []
        tail = content[tag + 5:]
        if any(marker in tail for marker in ('<', '>', '"', "'", '`', '\\', '#')):
            return []
        pos = tag + 5
        while pos < len(content):
            if content.startswith('//', pos):
                end = content.find('\n', pos + 2)
                if end < 0:
                    break
                pos = end + 1
            elif content.startswith('/*', pos):
                end = content.find('*/', pos + 2)
                if end < 0:
                    return []
                pos = end + 2
            elif content[pos] == '/':
                return []
            else:
                pos += 1
        masked = _java_regex_code_mask(content)
        if masked is None or cls._PHP_REF_HALT.search(masked) is not None:
            return []
        masked = masked[:tag] + ' ' * 5 + masked[tag + 5:]
        braces = parens = brackets = 0
        found = []
        for i, raw in enumerate(masked.split('\n'), 1):  # line-model: each line drops its trailing CR below
            line = raw.removesuffix('\r')
            if len(line) > cls._MAX_LINE or '\r' in line:
                return []
            if braces == parens == brackets == 0:
                match = cls._PHP_REF_HEAD.match(line)
                if (match is not None and match.end() <= 4096
                        and match.group(1).lower() not in cls._PHP_REF_RESERVED | cls._CONTROL_FLOW_NAMES):
                    found.append(FunctionInfo(name=match.group(1), line_start=i))
            for char in line:
                if char == '{':
                    braces += 1
                elif char == '}':
                    braces -= 1
                elif char == '(':
                    parens += 1
                elif char == ')':
                    parens -= 1
                elif char == '[':
                    brackets += 1
                elif char == ']':
                    brackets -= 1
                if min(braces, parens, brackets) < 0:
                    return []
        return found if braces == parens == brackets == 0 else []

    def extract(self, _filepath: str, content: str) -> list[FunctionInfo]:
        functions = []
        seen = set()
        patterns: Sequence[str] = self.PATTERNS
        if str(_filepath).lower().endswith(".cs"):
            patterns = (self.PATTERNS[0], self._CS_BRACE_PATTERN)

        lines = content.split('\n')  # line-model: byte-decoded inventory content; per-line matchers are prefix-anchored or strip()-normalised
        if str(_filepath).lower().endswith(".cs"):
            comment_lines = self._csharp_comment_header_lines(content)
            if comment_lines is not None:
                lines = [line.removesuffix("\r") for line in comment_lines]
        for i, line in enumerate(lines, 1):
            if len(line) > self._MAX_LINE:
                continue
            matched = False
            for pattern in patterns:
                match = re.search(pattern, line)
                if match:
                    name = match.group(1)
                    if name in self._CONTROL_FLOW_NAMES:
                        continue
                    if name not in seen:
                        functions.append(FunctionInfo(name=name, line_start=i))
                        seen.add(name)
                    matched = True
                    break
            if matched:
                continue
            match = self._ALLMAN_HEAD.search(line)
            if not match:
                continue
            name = match.group(1)
            if name in self._CONTROL_FLOW_NAMES or name in seen:
                continue
            # Signature only counts when a brace block opens below it.
            j = i  # 0-based index of the line after the signature
            stop = min(len(lines), i + 1 + self._ALLMAN_BRACE_LOOKAHEAD)
            while j < stop and not lines[j].strip():
                j += 1
            if j < len(lines) and lines[j].lstrip().startswith('{'):
                functions.append(FunctionInfo(name=name, line_start=i))
                seen.add(name)

        if str(_filepath).lower().endswith(".cs"):
            for function in self._tuple_csharp_methods(content):
                if function.name not in seen:
                    functions.append(function)
                    seen.add(function.name)
            for function in self._escaped_csharp_methods(content):
                if function.name not in seen:
                    functions.append(function)
                    seen.add(function.name)
            for function in self._expression_csharp_methods(content):
                if function.name not in seen:
                    functions.append(function)
                    seen.add(function.name)
            for function in self._default_csharp_constructors(content):
                if function.name not in seen:
                    functions.append(function)
                    seen.add(function.name)
            # Preserve every existing row and its relative order; raw escaped
            # display names are distinct observations, not canonical aliases.
            functions.sort(key=lambda function: function.line_start)
        if str(_filepath).lower().endswith(".php"):
            for function in self._reference_return_php_functions(content):
                if function.name not in seen:
                    functions.append(function)
                    seen.add(function.name)
            functions.sort(key=lambda function: function.line_start)
        if str(_filepath).lower().endswith((".kt", ".kts")):
            for function in self._backtick_kotlin_functions(content):
                if function.name not in seen:
                    functions.append(function)
                    seen.add(function.name)
            for function in self._extension_kotlin_functions(content):
                if function.name not in seen:
                    functions.append(function)
                    seen.add(function.name)
            for function in self._generic_kotlin_functions(content):
                if function.name not in seen:
                    functions.append(function)
                    seen.add(function.name)
            functions.sort(key=lambda function: function.line_start)
        if str(_filepath).lower().endswith(".rs"):
            for function in self._raw_rust_functions(content):
                if function.name not in seen:
                    functions.append(function)
                    seen.add(function.name)
            functions.sort(key=lambda function: function.line_start)
        if str(_filepath).lower().endswith(".scala"):
            for function in self._symbolic_scala_functions(content):
                if function.name not in seen:
                    functions.append(function)
                    seen.add(function.name)
            functions.sort(key=lambda function: function.line_start)
        return functions


class RubyExtractor:
    """Regex fallback for Ruby when ``tree_sitter_ruby`` is absent.

    Idiomatic Ruby defines methods WITHOUT parentheses (``def foo``),
    which the GenericExtractor's mandatory ``(`` never matched — a
    grammar-less host inventoried whole Ruby codebases as
    interstitial-only. Anchored to line start (defs are statements),
    tolerating ``self.`` singleton receivers and the ``?``/``!``/``=``
    name suffixes. No ``line_end`` — Ruby closes blocks with ``end``,
    which plain regex can't pair reliably; lookup falls back to fuzzy
    matching, same as the other span-less fallbacks.
    """

    _DEF_RE = re.compile(r'^\s*def\s+(?:self\.)?([A-Za-z_]\w*[?!=]?)')

    # Optional operator declarations use a deliberately closed decoded-source
    # subset. No new Ruby lexer: unsupported literal/data markers refuse the
    # ENTIRE new route, preserving all legacy named-method observations.
    _OPERATOR_DEF_RE = re.compile(
        r"^[ \t]*def[ \t]+(?:self\.)?"
        r"(\[\]=|<=>|===|\*\*|<<|>>|<=|>=|==|!=|=~|!~|\+@|-@|\[\]|[+\-*/%&|^~!<>`])"
        r"(?=$|[ \t(;#])"
    )
    _OPERATOR_SOURCE_CAP = 65536
    _OPERATOR_LINE_CAP = 16384
    _OPERATOR_COUNT_CAP = 256

    @classmethod
    def _operator_methods(cls, content: str) -> list[FunctionInfo] | None:
        if len(content) > cls._OPERATOR_SOURCE_CAP:
            return None
        found: list[FunctionInfo] = []
        for i, raw in enumerate(content.split("\n"), 1):  # line-model: each line drops its trailing CR below
            line = raw.removesuffix("\r")
            if len(line) > cls._OPERATOR_LINE_CAP or "\r" in line:
                return None
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if line.lstrip().startswith(("=begin", "=end", "__END__")):
                return None
            match = cls._OPERATOR_DEF_RE.match(line)
            # Exempt only a complete admitted operator-name token, never its
            # parameters/body/tail. A heredoc default still contains its <<.
            checked = (line[:match.start(1)] + " " * len(match.group(1)) + line[match.end(1):]
                       if match is not None else line)
            if any(marker in checked for marker in ("'", '"', "`", "/", "%", "<<", "\\")):
                return None
            if match is not None:
                if len(found) >= cls._OPERATOR_COUNT_CAP:
                    return None
                name = match.group(1)
                found.append(FunctionInfo(name=name, line_start=i, signature=f"def {name}"))
        return found

    _LITERAL_HEREDOC_OPEN = re.compile(
        r"^[ \t]*([a-z_][A-Za-z0-9_]{0,127})[ \t]*=[ \t]*"
        r"<<'([A-Za-z_][A-Za-z0-9_]{0,63})'[ \t]*(?:#.*)?$"
    )
    _HEREDOC_RESERVED = frozenset({
        "alias", "and", "begin", "break", "case", "class", "def", "defined",
        "do", "else", "elsif", "end", "ensure", "false", "for", "if", "in",
        "module", "next", "nil", "not", "or", "redo", "rescue", "retry",
        "return", "self", "super", "then", "true", "undef", "unless",
        "until", "when", "while", "yield",
    })

    @classmethod
    def _literal_heredoc_header_lines(cls, content: str) -> list[str] | None:
        """Blank one proved single-quoted heredoc, or preserve all legacy text.

        Only a standalone local assignment and exact column-zero terminator
        are admitted. Outside that literal, unsupported lexical markers
        decline the whole filter. No interpolation or general Ruby lexer.
        """
        if (len(content) > cls._OPERATOR_SOURCE_CAP
                or any(ch not in '\t\r\n' and not ' ' <= ch <= '~' for ch in content)):
            return None
        lines = content.split('\n')  # line-model: each line drops its trailing CR below
        masked = list(lines)
        seen = False
        at = 0
        while at < len(lines):
            raw = lines[at]
            line = raw.removesuffix('\r')
            if len(line) > cls._OPERATOR_LINE_CAP or '\r' in line:
                return None
            opener = cls._LITERAL_HEREDOC_OPEN.match(line)
            if opener is not None:
                if seen or opener.group(1) in cls._HEREDOC_RESERVED:
                    return None
                seen = True
                label = opener.group(2)
                at += 1
                while at < len(lines):
                    body = lines[at].removesuffix('\r')
                    if len(body) > cls._OPERATOR_LINE_CAP or '\r' in body:
                        return None
                    masked[at] = ''
                    if body == label:
                        break
                    at += 1
                if at == len(lines):
                    return None
            else:
                # With no admitted literal opener, '#' is a code comment;
                # all other quote/regex/percent/heredoc contexts are unknown.
                code = line.split('#', 1)[0]
                if (code.lstrip(' \t').startswith(('=begin', '=end', '__END__'))
                        or any(marker in code for marker in ("'", '"', '`', '/', '%', '<<', '\\'))):
                    return None
            at += 1
        return masked if seen else None

    def extract(self, _filepath: str, content: str) -> list[FunctionInfo]:
        functions: list[FunctionInfo] = []
        seen: set = set()
        lines = content.split('\n')  # line-model: the end marker is compared without its CR; the rest is matched by prefix
        if len(content) <= self._OPERATOR_SOURCE_CAP:
            # Only the first exact physical column-zero marker is considered.
            # Existing closed admission proves it is not inside a literal/doc
            # context; an unknown prefix retains the entire legacy input.
            for offset, raw in enumerate(lines):
                if raw.removesuffix("\r") != "__END__":
                    continue
                prefix = "\n".join(lines[:offset])
                if self._operator_methods(prefix) is not None:
                    content = prefix
                    lines = lines[:offset]
                break
        header_lines = self._literal_heredoc_header_lines(content)
        for i, line in enumerate(lines if header_lines is None else header_lines, 1):  # unchanged physical LF rows
            if line.lstrip().startswith('#'):
                continue
            m = self._DEF_RE.match(line)
            if not m:
                continue
            # A receiver prefix is not a method identity. Check the unmatched
            # suffix after the greedy legacy match (no regex backtracking into
            # a shorter name); dynamic/qualified receivers stay unsupported.
            tail = line[m.end():].lstrip(" \t")
            if tail.startswith((".", "::")):
                continue
            name = m.group(1)
            if name in seen:
                continue
            functions.append(FunctionInfo(
                name=name,
                line_start=i,
                signature=f"def {name}",
            ))
            seen.add(name)
        for function in self._operator_methods(content) or ():
            if function.name not in seen:
                functions.append(function)
                seen.add(function.name)
        functions.sort(key=lambda function: function.line_start)
        return functions


# ---------------------------------------------------------------------------
# Tree-sitter extractor (optional — rich metadata for all languages)
# ---------------------------------------------------------------------------

try:
    from tree_sitter import Language
    _TS_AVAILABLE = True
except ImportError:
    _TS_AVAILABLE = False


# Per-language Parser cache — shared with call_graph.py via
# core.inventory._ts_cache (per-thread; see that module for the
# thread-safety rationale). The local name is this module's
# test/monkeypatch seam: it is the SAME threading.local object, so
# clearing ``_TS_PARSER_LOCAL.parsers`` here clears the shared cache.
_TS_PARSER_LOCAL = _ts_cache._TS_PARSER_LOCAL

# PHP string/comment container node types: a token whose ancestry
# includes one of these is string/comment TEXT that error recovery
# re-tokenized (a broken ``${``/``{$`` interpolation), not code — the
# orphan-function recovery must never mint an item from it.
_PHP_STRING_ANCESTOR_TYPES = frozenset({
    "string", "encapsed_string", "heredoc", "nowdoc",
    "shell_command_expression", "comment",
})

def _ts_language(lang: str):
    """Load tree-sitter language grammar. Returns None if not installed.

    Grammar imports go through the shared failure-caching importer
    (core.inventory._ts_cache.import_grammar) so a grammar-less
    install pays the import machinery — and its fork-frozen lock
    hazard — once per process, not once per file.
    """
    if not _TS_AVAILABLE:
        # Mixed install: grammar wheels declare no dependency on the
        # tree_sitter runtime, so import_grammar below can succeed
        # while ``Language`` was never bound — the wrap call at the
        # bottom then raised NameError (not ImportError), escaping
        # consumers' ImportError-only catches (e.g. the audit
        # sink-guard extraction). No runtime → no grammar, regardless
        # of which wheels are installed.
        return None
    attr = "language"
    if lang == "python":
        module_name = "tree_sitter_python"
    elif lang == "java":
        module_name = "tree_sitter_java"
    elif lang == "javascript":
        module_name = "tree_sitter_javascript"
    elif lang in ("typescript", "tsx"):
        # Pre-2026-05-26 this branch loaded ``tree_sitter_javascript``,
        # which can't parse TS type annotations / interfaces / enums /
        # access modifiers / decorators — a typed file produced ERROR
        # nodes and extracted ZERO functions (the same class of bug the
        # cpp branch had with tree_sitter_c). ``.ts`` and ``.tsx`` need
        # DIFFERENT grammars: ``language_typescript`` parses ``<T>x`` casts
        # but errors on JSX; ``language_tsx`` parses JSX but errors on the
        # cast syntax. Pick by the language (``.tsx`` → ``tsx``).
        module_name = "tree_sitter_typescript"
        attr = "language_tsx" if lang == "tsx" else "language_typescript"
    elif lang == "c":
        module_name = "tree_sitter_c"
    elif lang == "cpp":
        # Pre-2026-05-16 this branch loaded ``tree_sitter_c``,
        # which can't parse class / method / template / namespace
        # / qualified-id shapes. Inline class methods and
        # out-of-line destructors were silently dropped from
        # ``extract_functions`` output. Using the cpp-specific
        # grammar gives the extractor the right node types
        # (``class_specifier``, ``destructor_name``, etc.).
        module_name = "tree_sitter_cpp"
    elif lang == "go":
        module_name = "tree_sitter_go"
    elif lang == "rust":
        module_name = "tree_sitter_rust"
    elif lang == "csharp":
        module_name = "tree_sitter_c_sharp"
    elif lang == "ruby":
        module_name = "tree_sitter_ruby"
    elif lang == "php":
        module_name = "tree_sitter_php"
        attr = "language_php"
    elif lang == "lua":
        module_name = "tree_sitter_lua"
    elif lang == "scala":
        # Without this branch .scala fell through to the regex
        # extractor: no ``line_end`` on any function, and roughly a
        # third fewer functions found. ``line_end`` is what the
        # source-slicing consumers key on, so a JVM target like
        # Kafka (Scala broker core, Java clients) silently got a
        # partial inventory on its Scala half only. Same failure
        # shape as the cpp and typescript branches above.
        module_name = "tree_sitter_scala"
    elif lang == "kotlin":
        module_name = "tree_sitter_kotlin"
    elif lang == "swift":
        module_name = "tree_sitter_swift"
    else:
        return None
    mod = _ts_cache.import_grammar(module_name)
    if mod is None:
        return None
    language_fn = getattr(mod, attr, None)
    if language_fn is None:
        return None
    return Language(language_fn())


def _ts_parser_for(lang: str):
    """Return a per-thread cached ``TSParser`` for ``lang``, or None
    if the grammar isn't installed. Cache shared with call_graph
    (disjoint key spaces — see core.inventory._ts_cache).
    """
    return _ts_cache.cached_parser(lang, lambda: _ts_language(lang))


class TreeSitterExtractor:
    """Extract functions with rich metadata using tree-sitter.

    Language-agnostic tree walking with language-specific node type mappings.
    Falls back gracefully when a grammar isn't installed.
    """

    # Node types that represent functions/methods per language
    _FUNC_TYPES: ClassVar[dict[str, tuple]] = {
        "python": ("function_definition",),
        "java": ("method_declaration", "constructor_declaration", "compact_constructor_declaration"),
        "javascript": ("function_declaration", "generator_function_declaration", "method_definition", "arrow_function"),
        "typescript": ("function_declaration", "generator_function_declaration", "method_definition", "arrow_function"),
        "tsx": ("function_declaration", "generator_function_declaration", "method_definition", "arrow_function"),
        "c": ("function_definition",),
        "cpp": ("function_definition",),
        "go": ("function_declaration", "method_declaration"),
        "csharp": ("method_declaration", "constructor_declaration",
                   "local_function_statement",
                   # operator overloads / conversions / indexers carry method
                   # bodies (logic) — previously dropped from the inventory.
                   "operator_declaration", "conversion_operator_declaration",
                   "indexer_declaration"),
        "ruby": ("method", "singleton_method"),
        "php": ("method_declaration", "function_definition"),
        # Rust: ``fn`` with a body (free fns, impl methods, trait default
        # methods). Trait method SIGNATURES (no body) are
        # ``function_signature_item`` — intentionally excluded (no code).
        "rust": ("function_item",),
        "lua": ("function_declaration", "function_definition"),
        # Scala: ``def`` with a body is ``function_definition`` — NOT
        # Java's ``method_declaration``. Reusing the Java node names
        # here extracts zero functions from a file that parses cleanly.
        # An abstract trait/interface ``def`` with no body parses as
        # ``function_declaration`` and is intentionally excluded (no
        # code to review), matching the Rust rule above.
        "scala": ("function_definition",),
        # Kotlin: ``fun`` bodies + secondary constructors. Abstract /
        # interface ``fun`` without a body still parses as
        # function_declaration but carries no function_body — kept, since
        # unlike Rust/Scala the node type doesn't distinguish and callers
        # tolerate line_start==line_end signatures.
        "kotlin": ("function_declaration", "secondary_constructor"),
        # Swift: ``func`` + ``init``/``deinit``. Protocol requirement
        # signatures are ``protocol_function_declaration`` — excluded
        # (no body), matching the Rust/Scala signature rule.
        "swift": ("function_declaration", "init_declaration",
                  "deinit_declaration"),
    }

    _CLASS_TYPES: ClassVar[dict[str, tuple]] = {
        "python": ("class_definition",),
        "java": ("class_declaration", "interface_declaration",
                 "enum_declaration", "record_declaration"),
        "javascript": ("class_declaration",),
        "typescript": ("class_declaration", "abstract_class_declaration"),
        "tsx": ("class_declaration", "abstract_class_declaration"),
        "c": (),
        "cpp": ("class_specifier", "struct_specifier"),
        "go": (),
        "csharp": ("class_declaration", "interface_declaration",
                   "struct_declaration", "record_declaration"),
        "ruby": ("class", "module"),
        "php": ("class_declaration", "interface_declaration", "trait_declaration"),
        # Rust: ``impl`` / ``trait`` bodies host the methods (struct/enum hold
        # no fns). ``impl Trait for Foo`` associates its methods with ``Foo``;
        # ``trait T`` with ``T`` (for default methods).
        "rust": ("impl_item", "trait_item"),
        "lua": (),
        # Scala hosts methods in all three; ``object`` is where the
        # singleton/companion helpers live, which is a lot of a typical
        # Scala service's logic.
        "scala": ("class_definition", "object_definition", "trait_definition"),
        # Kotlin: class_declaration covers class/interface/enum (the
        # grammar reuses one node type); object_declaration is the
        # singleton/companion host.
        "kotlin": ("class_declaration", "object_declaration"),
        # Swift: class_declaration covers class/struct/enum/extension
        # (one node type, keyword child differs); protocols host
        # default implementations via extensions but the declaration
        # itself is tracked for hierarchy.
        "swift": ("class_declaration", "protocol_declaration"),
    }

    def __init__(self, language: str) -> None:
        self.language = language
        self.func_types = self._FUNC_TYPES.get(language, ())
        self.class_types = self._CLASS_TYPES.get(language, ())
        parser = _ts_parser_for(language)
        if parser is None:
            msg = f"tree-sitter grammar not available for {language}"
            raise RuntimeError(msg)
        self.parser = parser
        # Amortized seen-name cache for the C recovery helpers;
        # reset at the top of every extract().
        self._seen_cache: tuple[int, set[str]] = (0, set())
        self.refused_named_spans = False

    def extract(
        self, filepath: str, content: str, _tree=None, *, _tree_cache: dict | None = None,
        raise_on_error: bool = False,
    ) -> list[FunctionInfo]:
        """Extract spans, optionally propagating parse and function metadata errors.

        Refused named spans also raise when requested. Recovery from syntax
        errors or unnamed nodes remains unchanged.
        """
        self._source_bytes = content.encode()
        self._go_source_sha256 = hashlib.sha256(self._source_bytes).hexdigest() if self.language == "go" else ""
        if _tree is None:
            try:
                # parse_origin: a budget-abandoned parse must name
                # this file on the run's analysis-gap trail.
                from core.run.gaps import parse_origin
                with parse_origin(filepath):
                    _tree = self.parser.parse(self._source_bytes)
            except Exception as e:  # noqa: BLE001 — caller falls back to regex
                logger.warning("tree-sitter parse failed for %s: %s", filepath, e)
                if raise_on_error:
                    raise
                return []  # Caller will fall back to regex extractor
        # \n-model split: consumers index this list with
        # tree-sitter rows, which count \n only — a
        # splitlines() view mis-numbered recovered K&R/macro
        # function ends after any string-literal form feed.
        self._source_lines = split_lines(content)
        self._seen_cache = (0, set())
        self.refused_named_spans = False
        self._php_recovered: list[FunctionInfo] = []
        self._symbol_definitions = {}
        if self.language in ("cpp", "csharp", "c_sharp", "php", "ruby"):
            from core.inventory.symbols import analyse_symbols
            symbols = analyse_symbols(content, self.language, _tree)
            self._symbol_definitions = {d["start_byte"]: d for d in symbols["definitions"]}
        functions: list[FunctionInfo] = []
        if self.language == "java":
            # Local proof for this invocation only. A raw Unicode-prelex escape
            # may change lexical owners despite a clean native CST. Outside the
            # bounded faithful view retain legacy access metadata, never infer it.
            java_interface_visibility = (
                len(content) <= 64 * 1024 and not _tree.root_node.has_error
                and "\\u" not in content)
            # This exact tree/walk owns eligibility, including on reentry.
            compact_records = self._index_java_compact_records(_tree.root_node)
            self._walk(_tree.root_node, functions, class_name=None, class_attributes=(),
                       raise_on_error=raise_on_error, java_compact_records=compact_records,
                       java_interface_visibility=java_interface_visibility)
        else:
            self._walk(_tree.root_node, functions, class_name=None, class_attributes=(),
                       raise_on_error=raise_on_error)
        if self.language == "php" and self._php_recovered:
            # Resolve the spans the lone-token recovery deferred and
            # clamp parsed spans that error-recovery inflated over a
            # recovered declaration (see _php_fill_recovered_spans).
            self._php_fill_recovered_spans(functions)
        if self.language in ("c", "cpp"):
            # Fill the spans the orphan-declarator recovery deferred
            # (fragmented K&R body openers) from one shared brace-
            # event pass; every tree-sitter-parsed function already
            # carries its span and is left untouched.
            CExtractor._fill_line_ends(self._source_lines, functions)
        if _tree_cache is not None:
            _tree_cache["tree"] = _tree
        return functions

    def _class_annotations(self, node) -> list[str]:
        """Annotations / attributes declared on a class/interface.

        Java: the ``modifiers`` block holds ``marker_annotation`` / ``annotation``.
        C#: ``attribute_list`` children hold ``[Attr]`` attributes. Other
        languages put neither here, so this returns ``[]`` for them.
        """
        out: list[str] = []
        for child in node.children:
            if child.type == "modifiers":
                out.extend(mod.text.decode().lstrip("@") for mod in child.children if mod.type in ("marker_annotation", "annotation"))
            elif child.type == "attribute_list":
                # C#: attribute_list → attribute. PHP: attribute_list →
                # attribute_group → attribute (deeper nesting).
                if self.language == "php":
                    out.extend(self._php_attr_names(child))
                else:
                    out.extend(self._csharp_attr_names(child))
            elif child.type in ("base_clause", "class_interface_clause"):
                # PHP: ``extends Base`` / ``implements I1, I2`` — record the base
                # type names so framework bases (Controller / AbstractController
                # / Command / ShouldQueue …) can mark the class's methods entries.
                out.extend(n.text.decode() for n in child.children
                           if n.type in ("name", "qualified_name"))
            elif child.type == "superclass":
                # Ruby: ``class X < ApplicationController`` — base is a
                # ``constant`` / ``scope_resolution``. Java: ``extends Foo`` —
                # base is a ``type_identifier`` / ``generic_type``. Capture both.
                out.extend(sc.text.decode() for sc in child.children if sc.type in ("constant", "scope_resolution"))          # Ruby
                out.extend(self._java_base_names(child))       # Java (no-op for Ruby)
            elif child.type in ("super_interfaces", "extends_interfaces"):
                # Java: ``implements Bar`` / interface ``extends Baz`` — record
                # the base type names so framework bases (JpaRepository →
                # Spring Data, Validator → a framework-dispatched interface)
                # can mark the class's methods as entries.
                out.extend(self._java_base_names(child))
            elif child.type == "argument_list" and self.language == "python":
                # Python: ``class V(APIView, LoginRequiredMixin, metaclass=M)``
                # — the base classes live in the argument_list. Record their
                # simple tail names (``rest_framework.views.APIView`` →
                # ``APIView``) so framework base classes (Django/DRF/Flask
                # class-based views) can mark the class's methods as entries.
                # Skip keyword args (``metaclass=…``).
                out.extend(b.text.decode().split(".")[-1].strip() for b in child.children if b.type in ("identifier", "attribute"))
            elif child.type == "base_list":
                # C#: ``: ControllerBase, IFoo<int>`` — record base/interface
                # tail names so framework base classes (ControllerBase / Hub /
                # BackgroundService) mark the class's methods as entries. Bases
                # are identifier / qualified_name / generic_name children.
                for b in child.children:
                    if b.type in ("identifier", "qualified_name"):
                        out.append(b.text.decode().split(".")[-1].strip())
                    elif b.type == "generic_name":
                        ident = next((g for g in b.children
                                      if g.type == "identifier"), None)
                        if ident is not None:
                            out.append(ident.text.decode())
        return out

    @staticmethod
    def _java_base_names(node) -> list[str]:
        """Base type tail-names from a Java ``superclass`` / ``super_interfaces``
        / ``extends_interfaces`` node (``JpaRepository<Owner,Integer>`` →
        ``JpaRepository``; ``org.x.Validator`` → ``Validator``). Iterates the
        individual type nodes (a ``type_list`` separates them with ``,`` tokens)
        so a generic's inner comma isn't mistaken for a type separator."""
        _TYPE_NODES = ("type_identifier", "scoped_type_identifier", "generic_type")
        out: list[str] = []

        def add(tn) -> None:
            base = tn.text.decode().split("<")[0].strip().split(".")[-1].strip()
            if base:
                out.append(base)

        for n in node.children:
            if n.type == "type_list":
                for tn in n.children:
                    if tn.type in _TYPE_NODES:
                        add(tn)
            elif n.type in _TYPE_NODES:
                add(n)
        return out

    @staticmethod
    def _csharp_attr_names(attribute_list_node) -> list[str]:
        """Attribute names in one C# ``attribute_list`` (``[HttpGet, Route(\"x\")]``
        → ``["HttpGet", "Route"]``). The name is the ``attribute`` node's leading
        identifier / qualified_name; reachability tail-matches it."""
        out: list[str] = []
        for a in attribute_list_node.children:
            if a.type != "attribute":
                continue
            for ac in a.children:
                if ac.type in ("identifier", "qualified_name"):
                    out.append(ac.text.decode())
                    break
        return out

    def _csharp_attributes(self, node) -> list[str]:
        """C# attributes on a method/ctor — its ``attribute_list`` children."""
        if self.language != "csharp":
            return []
        out: list[str] = []
        for child in node.children:
            if child.type == "attribute_list":
                out.extend(self._csharp_attr_names(child))
        return out

    @staticmethod
    def _php_attr_names(attribute_list_node) -> list[str]:
        """Attribute names in one PHP ``attribute_list`` — nests one level deeper
        than C#: ``attribute_list → attribute_group → attribute → name``
        (``#[Route('/x')]`` → ``["Route"]``)."""
        out: list[str] = []
        for grp in attribute_list_node.children:
            if grp.type != "attribute_group":
                continue
            for a in grp.children:
                if a.type != "attribute":
                    continue
                for c in a.children:
                    if c.type in ("name", "qualified_name"):
                        out.append(c.text.decode())
                        break
        return out

    def _php_attributes(self, node) -> list[str]:
        """PHP attributes on a method — its ``attribute_list`` children."""
        if self.language != "php":
            return []
        out: list[str] = []
        for child in node.children:
            if child.type == "attribute_list":
                out.extend(self._php_attr_names(child))
        return out

    # Sibling node types allowed between a TS/JS decorator and the
    # declaration it decorates (keywords / modifiers / punctuation).
    _TS_DECORATOR_SKIP = frozenset({
        "export", "default", "abstract", "async", "static", "readonly",
        "accessibility_modifier", "comment", "override",
    })

    def _ts_decorators(self, node: "Node") -> list[str]:
        """Decorators on a JS/TS class or method. tree-sitter-typescript
        places ``@Foo(...)`` as a preceding SIBLING of the decorated node
        (inside class_body / export_statement), not a wrapper as Python does.
        Walk back over decorators + intervening keywords, stopping at the
        first real node. Stored ``@``-stripped (e.g. ``Controller('x')``),
        like Java annotations, so reachability tail-matching works uniformly.
        Gated to JS-family languages so Python's decorated_definition path
        (handled separately) isn't double-counted.
        """
        if self.language not in ("javascript", "typescript", "tsx"):
            return []
        out: list[str] = []
        sib = node.prev_sibling
        while sib is not None:
            if sib.type == "decorator":
                out.append(sib.text.decode().lstrip("@").strip())  # type: ignore[union-attr]
            elif sib.is_named and sib.type not in self._TS_DECORATOR_SKIP:
                break  # a real declaration / statement — decorators stop here
            sib = sib.prev_sibling
        out.reverse()
        return out

    def _walk(self, node, functions: list[FunctionInfo], class_name: str | None,
              class_attributes: Sequence[str] = (), *, raise_on_error: bool = False,
              java_compact_records: dict | None = None,
              java_interface_visibility: bool = False) -> None:
        # Iterative (explicit stack), not recursive: real source parses
        # deeply enough to blow Python's recursion limit (openssl's
        # s3_lib.c reaches ~1000 levels), and the resulting
        # RecursionError is a RuntimeError subclass that upstream
        # handling read as "grammar not installed" — silently losing
        # rich extraction for the whole file. Children are pushed in
        # reverse so traversal order (and item order) matches the old
        # recursive pre-order walk.
        # Each frame carries the PARENT node's type, and — for the
        # C/C++ recovery parents only — the parent's children list
        # plus the child's index. Node.parent / Node.next_sibling
        # re-locate the node from the tree root on every access,
        # O(child index) inside the huge flat ERROR node a fragmented
        # C parse produces — reading them per function_declarator in
        # the recovery arm below was quadratic over the whole walk
        # (and a cursor cannot substitute: TreeCursor treats the node
        # it was created from as its root and refuses to visit
        # siblings). The shared children list is one object per
        # parent; sibling scans stop at the next declarator-class
        # node, so consecutive recoveries scan disjoint segments —
        # amortized linear overall.
        recovery_parent = (
            self.language in ("c", "cpp")
            and node.type in ("translation_unit", "ERROR")
        ) or (
            # PHP orphan-function recovery (see
            # _recover_php_orphan_function) needs the same shared
            # sibling context at file scope and inside ERROR nodes.
            self.language == "php"
            and node.type in ("program", "ERROR")
        )
        kids = node.children
        stack: list[tuple[
            Any, str | None, Sequence[str], str,
            tuple[list, int] | None,
        ]] = [
            (kids[i], class_name, class_attributes, node.type,
             (kids, i) if recovery_parent else None)
            for i in range(len(kids) - 1, -1, -1)
        ]

        def _descend(parent, cname, cattrs) -> None:
            ptype = parent.type
            rec = (
                self.language in ("c", "cpp")
                and ptype in ("translation_unit", "ERROR")
            ) or (
                self.language == "php"
                and ptype in ("program", "ERROR")
            )
            pkids = parent.children
            stack.extend(
                (pkids[i], cname, cattrs, ptype,
                 (pkids, i) if rec else None)
                for i in range(len(pkids) - 1, -1, -1)
            )

        accessor_types = {"accessor_declaration": "", "computed_getter": "get",
                              "computed_setter": "set", "getter": "get", "setter": "set",
                              "computed_property": "get"}

        while stack:
            (child, class_name, class_attributes, parent_type,
             sibling_ctx) = stack.pop()
            if child.type in accessor_types and self.language in ("csharp", "swift", "kotlin"):
                if child.type == "computed_property" and any(
                    c.type in ("computed_getter", "computed_setter") for c in child.named_children
                ):
                    _descend(child, class_name, class_attributes)
                    continue
                body = child.child_by_field_name("body")
                if body is None:
                    body = next((c for c in child.named_children if c.type in (
                        "block", "statements", "function_body", "arrow_expression_clause")), None)
                prop = child.parent
                while prop is not None and prop.type != "property_declaration":
                    prop = prop.parent
                if prop is not None and body is not None:
                    prop_name = prop.child_by_field_name("name")
                    if prop_name is None:
                        variable = next((c for c in prop.named_children if c.type == "variable_declaration"), None)
                        prop_name = next((c for c in variable.named_children if c.type == "identifier"), None) if variable else None
                    if prop_name is not None:
                        direction = accessor_types[child.type] or next(
                            (c.type for c in child.children if c.type in ("get", "set", "init", "add", "remove")), "access")
                        owner: str | None = _declaration_scope(child)
                        name: str | None; name = f"{prop_name.text.decode()}.{direction}"
                        functions.append(FunctionInfo(
                            name=f"{owner}::{name}" if owner else name,
                            line_start=child.start_point[0] + 1, line_end=child.end_point[0] + 1,
                            metadata=FunctionMetadata(class_name=class_name),
                        ))
                _descend(child, class_name, class_attributes)
                continue
            if child.type in self.class_types:
                cname = self._get_name(child)
                # Class-level stereotype signal: Java modifier annotations
                # OR JS/TS class decorators (@Controller / @Injectable /
                # @Entity / @Component …) attached as preceding siblings.
                cattrs = self._ts_decorators(child) + self._class_annotations(child)
                _descend(child, cname, cattrs)
            elif self.language == "javascript" and child.type == "class":
                # Match the call producer's existing synthetic const-bound class
                # identity. Other class expressions are opaque owner boundaries.
                owner = None
                declarator = child.parent
                declaration = declarator.parent if declarator is not None else None
                root = declaration.parent if declaration is not None else None
                if (declarator is not None and declarator.type == "variable_declarator"
                        and declaration is not None and declaration.type == "lexical_declaration"
                        and root is not None and root.type == "program"
                        and root.end_byte <= 64 * 1024 and not root.has_error
                            and root.text.isascii() and b"\\u" not in root.text
                        and any(c.type == "const" for c in declaration.children)
                        and declarator.child_by_field_name("value") == child):
                    target = declarator.child_by_field_name("name")
                    if (target is not None and target.type == "identifier"
                            and target.text.isascii() and b"\\" not in target.text):
                        owner = target.text.decode()
                for member in reversed(child.children):
                    if member.type == "class_body":
                        for body_member in reversed(member.children):
                            member_owner = owner if body_member.type == "method_definition" else None
                            stack.append((body_member, member_owner, (), member.type, None))
                    else:
                        stack.append((member, class_name, class_attributes, child.type, None))
            elif (self.language in ("javascript", "typescript", "tsx")
                  and child.type == "object"):
                # Object-literal members are not members of an enclosing named
                # class. Keep their existing units, but not that class's owner
                # or stereotypes; a nested named class establishes its own.
                _descend(child, None, ())
            elif (self.language == "java" and child.type == "class_body"
                  and parent_type in ("object_creation_expression", "enum_constant")):
                # Anonymous bodies have an actual class owner, but no named
                # source identity we can represent. Do not borrow the enclosing
                # named class or its stereotypes; header/argument frames retain
                # their original context and named nested classes restore theirs.
                _descend(child, None, ())
            elif child.type == "public_field_definition":
                # TS class property holding an arrow / function expression —
                # ``handler = (x) => {...}`` (Angular/NestJS/event handlers).
                # A real function the inventory must see; not a method_definition.
                arrow = self._find_child(child, ("arrow_function", "function"))
                name = self._get_name(child)
                if arrow and name:
                    fattrs = self._ts_decorators(child)
                    functions.append(FunctionInfo(
                        name=name,
                        line_start=child.start_point[0] + 1,
                        line_end=child.end_point[0] + 1,
                        signature=child.text.decode()[:200].split("{")[0].strip(),
                        metadata=FunctionMetadata(
                            class_name=class_name,
                            visibility=self._ts_member_visibility(child),
                            attributes=fattrs,
                            parameters=self._extract_parameters(arrow),
                            class_attributes=list(class_attributes),
                        ),
                    ))
                _descend(child, class_name, class_attributes)
                continue
            elif child.type in ("lexical_declaration", "variable_declaration"):
                # JS/TS: const foo = () => {} — arrow function inside variable declaration
                _descend(child, class_name, class_attributes)
                continue
            elif child.type == "variable_declarator":
                # JS/TS: const bar = () => {} or const bar = function() {}
                arrow = self._find_child(child, ("arrow_function", "function"))
                if arrow is None and self.language == "javascript":
                    # Native JS names this documented assigned form differently.
                    value = child.child_by_field_name("value")
                    binding = child.child_by_field_name("name")
                    if (value is not None and value.type == "function_expression"
                            and not value.has_error and not value.is_missing
                            and binding is not None and binding.type == "identifier"
                            and not binding.has_error and not binding.is_missing):
                        arrow = value
                if arrow:
                    name = self._get_name(child)  # Name from the variable
                    if name:
                        params = self._extract_parameters(arrow)
                        exported = child.parent and child.parent.parent and \
                                   child.parent.parent.type == "export_statement"
                        functions.append(FunctionInfo(
                            name=name,
                            line_start=child.start_point[0] + 1,
                            line_end=child.end_point[0] + 1,
                            signature=child.text.decode()[:200].split("{")[0].strip(),
                            metadata=FunctionMetadata(
                                class_name=class_name,
                                visibility="exported" if exported else None,
                                parameters=params,
                            ),
                        ))
                    _descend(arrow, class_name, class_attributes)
                    continue
                _descend(child, class_name, class_attributes)
                continue
            elif child.type in self.func_types:
                # JS/TS: method/function decorators are preceding siblings
                # (@Get() / @Cron() …). Python: a decorated_definition wrapper.
                # C#: ``[HttpGet]`` attribute_list children (gathered here).
                attrs = (self._ts_decorators(child) + self._csharp_attributes(child)
                         + self._php_attributes(child))
                parent = child.parent
                if parent and parent.type == "decorated_definition":
                    for sib in parent.children:
                        if sib.type == "decorator":
                            attrs.append(sib.text.decode().lstrip("@"))
                    child = self._find_child(parent, self.func_types) or child

                try:
                    if self.language == "java":
                        fi = self._extract_function(child, class_name, attrs, class_attributes,
                                                    java_compact_records=java_compact_records,
                                                    java_interface_visibility=java_interface_visibility)
                    else:
                        fi = self._extract_function(child, class_name, attrs, class_attributes)
                    if fi:
                        if self.language == "go":
                            from core.inventory._go_names import go_definition_id
                            fi.definition_id = go_definition_id(child, self._go_source_sha256)
                            fi.start_byte, fi.end_byte = child.start_byte, child.end_byte
                        definition = self._symbol_definitions.get(child.start_byte)
                        if definition and definition["name"] == fi.name:
                            fi.qualified_name = definition["qualified_name"] if definition.get("identity_complete") else ""
                            fi.definition_id = definition["id"]
                            fi.start_byte = definition["start_byte"]
                            fi.end_byte = definition["end_byte"]
                        functions.append(fi)
                    elif self._get_name(child):
                        self.refused_named_spans = True
                        if raise_on_error:
                            raise RuntimeError("Named function span was refused")
                except Exception as e:  # noqa: BLE001 — skip one node, keep walking
                    self.refused_named_spans = True
                    logger.debug("tree-sitter: failed to extract function at line %d: %s", child.start_point[0]+1, e)
                    if raise_on_error:
                        raise
                if (self.language == "javascript" and child.type == "method_definition"
                        and child.parent is not None and child.parent.type == "class_body"
                        and child.parent.parent is not None
                        and child.parent.parent.type == "class"):
                    # Only the actual direct method receives the new owner;
                    # nested function units are not additional class methods.
                    _descend(child, None, ())
                else:
                    _descend(child, class_name, class_attributes)
            elif child.type == "decorated_definition":
                # Python: walk into decorated definitions
                _descend(child, class_name, class_attributes)
            elif (child.type == "function_declarator"
                  and self.language in ("c", "cpp")
                  and sibling_ctx is not None):
                # C/C++ fragmented-parse recovery: macros (ZEXPORT,
                # ZLIB_INTERNAL etc.) between return type and function
                # name cause tree-sitter to emit the function_declarator
                # as a top-level sibling instead of inside a
                # function_definition. Recover the name.
                self._recover_c_orphan_declarator(
                    child, functions, sibling_ctx)
            elif (child.type == "ERROR"
                  and self.language in ("c", "cpp")
                  and child.end_point[0] - child.start_point[0] > 2):
                # C/C++ ERROR node recovery: look for function_declarator
                # inside large ERROR nodes.
                self._recover_c_error_node(child, functions)
            elif (child.type == "function"
                  and self.language == "php"
                  and sibling_ctx is not None):
                # PHP fragmented-parse recovery: a construct the
                # grammar cannot parse inside a function body (e.g.
                # the removed-in-PHP-8 curly-brace offset syntax
                # ``$arr{"key"}``) makes tree-sitter drop the whole
                # enclosing function_definition and scatter its header
                # tokens (``function`` / name / formal_parameters /
                # ``{``) as loose siblings under the ERROR node. The
                # function then vanished from the inventory entirely:
                # its span was swallowed by the surrounding
                # interstitial item, so it was never scheduled for
                # review and invisible to coverage.
                self._recover_php_orphan_function(
                    child, functions, sibling_ctx)
            else:
                _descend(child, class_name, class_attributes)

    def _seen_names(self, functions: list[FunctionInfo]) -> set[str]:
        """Names of every function extracted so far, amortized.

        The recovery helpers used to rebuild ``{f.name for f in
        functions}`` on EVERY call — a second O(N²) in the same
        fragmented-parse flood the deferred span fill closes (one set
        build per recovered function). The cache extends the set with
        only the entries appended since the previous call; reset per
        :meth:`extract`. Semantics match the per-call rebuild: the
        set reflects the list at call time.
        """
        cached_len, names = self._seen_cache
        if cached_len > len(functions):
            cached_len, names = 0, set()
        for f in functions[cached_len:]:
            names.add(f.name)
        self._seen_cache = (len(functions), names)
        return names

    def _recover_c_orphan_declarator(
        self, decl_node: "Node", functions: list[FunctionInfo],
        sibling_ctx: tuple[list, int],
    ) -> None:
        """Recover a C function from a top-level function_declarator.

        When macros like ZEXPORT sit between the return type and the
        function name, tree-sitter emits the function_declarator as a
        sibling of the translation_unit root, not inside a
        function_definition. Find the name and estimate the end line by
        scanning forward for the matching compound_statement.

        K&R style with macros (``int ZEXPORT inflate(strm, flush)``)
        additionally fragments the body: the opening ``{`` becomes a
        bare token instead of a compound_statement. In that case the
        span is deferred to the shared brace-event fill
        (CExtractor._fill_line_ends, one lexical pass per file, run
        after the walk) — calling the per-function _find_end_brace
        walk here scanned to EOF for every fragmented opener that
        never re-balances, O(N²) on the PRIMARY tree-sitter path for
        fragmented C parses.
        """
        seen_names = self._seen_names(functions)
        name = None
        for sub in decl_node.children:
            if sub.type == "identifier":
                name = sub.text.decode()  # type: ignore[union-attr]
                break
        # RESERVED_WORDS here is belt-and-braces: reserved words lex as
        # keyword / primitive_type nodes, never as the `identifier`
        # child this arm reads, so no known input reaches this check —
        # it guards against grammar-version drift only.
        if not name or name in seen_names or name in CExtractor.RESERVED_WORDS:
            return
        end_line: int | None = decl_node.start_point[0] + 1
        # Siblings come from the walk's shared children list, not
        # Node.next_sibling: the sibling accessor re-locates the node
        # from its parent on every hop, O(child index) inside the
        # huge ERROR node a fragmented parse produces — the third
        # quadratic in the same flood. The scan stops at the next
        # declarator-class node, so consecutive recoveries cover
        # disjoint segments (amortized linear).
        siblings, idx = sibling_ctx
        for j in range(idx + 1, len(siblings)):  # no slice: a copy per
            sib = siblings[j]                    # recovery is quadratic
            if sib.type == "compound_statement":
                end_line = sib.end_point[0] + 1
                break
            if sib.type == "{":
                # None = "fill from the shared event stream" (the
                # same start-line-anchored semantics CExtractor's own
                # regex path uses for K&R bodies).
                end_line = None
                break
            if sib.type in ("function_definition", "function_declarator",
                            "preproc_include", "preproc_define"):
                break
        functions.append(FunctionInfo(
            name=name,
            line_start=decl_node.start_point[0] + 1,
            line_end=end_line,
            metadata=FunctionMetadata(visibility=None),
        ))

    def _recover_php_orphan_function(
        self, kw_node: "Node", functions: list[FunctionInfo],
        sibling_ctx: tuple[list, int],
    ) -> None:
        """Recover a PHP function whose header tokens sit loose under
        an ERROR/program node.

        When a body construct the grammar cannot parse (legacy
        curly-brace offset syntax ``$arr{"k"}``, other PHP-4-era
        forms) breaks the enclosing ``function_definition``,
        tree-sitter's error recovery emits the header as a loose token
        run — ``function``, ``name``, ``formal_parameters``, ``{`` —
        followed by the body's statements as further siblings. Without
        recovery the function owns no inventory item at all and the
        interstitial synthesiser swallows its span, so the code is
        never scheduled for review.

        The span end is bounded by the sibling stream: consecutive
        statement/token siblings extend the body; the body closes at a
        loose depth-zero ``}`` token, or at the first sibling that
        starts the NEXT top-level construct (another ``function``
        keyword, a parsed function/class node, or a comment that
        docblocks one — a comment followed by more statements is body
        text and keeps extending). An unbounded header (no body
        evidence at all) recovers nothing — a span guess over the rest
        of the file would swallow every sibling item.
        """
        # STRING-DEBRIS guard: a terminated comment/string keeps its
        # text inside the comment/string node, but a BROKEN
        # interpolation (``"... ${ junk }"``) makes tree-sitter
        # re-tokenize the string's own text as loose tokens — a
        # ``function`` keyword spelled in string data then reaches
        # this recovery and mints a phantom item for text that is not
        # code. The re-tokenized region still hangs under the string
        # node, so string-class ancestry identifies the debris.
        anc = kw_node.parent
        while anc is not None:
            if anc.type in _PHP_STRING_ANCESTOR_TYPES:
                return
            anc = anc.parent
        seen_names = self._seen_names(functions)
        siblings, idx = sibling_ctx
        j = idx + 1
        # Optional by-reference marker: ``function &name(...)``.
        if j < len(siblings) and siblings[j].type == "&":
            j += 1
        if j >= len(siblings) or siblings[j].type != "name":
            # Header tokens split across nesting levels: cascading
            # errors can leave the ``function`` keyword ALONE in a
            # tiny ERROR node while the name+parameter text was parsed
            # as an expression elsewhere. With string-class ancestry
            # screened above, the keyword token is sound evidence (a
            # terminated comment/string keeps its text inside its own
            # node), so recover the name from the source line at the
            # token's position; the span end is deferred to
            # _php_fill_recovered_spans (bounded by the next
            # declaration).
            self._recover_php_lone_function_token(kw_node, functions)
            return
        name_node = siblings[j]
        name = name_node.text.decode()
        if not name or name in seen_names:
            return
        j += 1
        if j >= len(siblings) or siblings[j].type != "formal_parameters":
            self._recover_php_lone_function_token(kw_node, functions)
            return
        params_node = siblings[j]
        j += 1

        _NEXT_DECL = ("function", *self.func_types, *self.class_types)
        depth = 0
        opened = False
        end_line: int | None = None
        k = j
        while k < len(siblings):
            sib = siblings[k]
            t = sib.type
            if t == "{":
                depth += 1
                opened = True
            elif t == "}":
                depth -= 1
                if opened and depth <= 0:
                    end_line = sib.end_point[0] + 1
                    break
            elif t in _NEXT_DECL:
                # Next top-level construct: body ended on the previous
                # sibling (tree-sitter folded the closing brace into
                # the last recovered statement node).
                break
            elif t == "comment":
                # A docblock owning the next declaration terminates the
                # body; a comment followed by more statements is body
                # commentary and keeps extending.
                nxt = siblings[k + 1] if k + 1 < len(siblings) else None
                if nxt is not None and nxt.type in _NEXT_DECL:
                    break
            else:
                end_line = sib.end_point[0] + 1
            k += 1
        if end_line is None:
            return
        line_start = kw_node.start_point[0] + 1
        if end_line < line_start:
            return
        params = []
        for param in params_node.children:
            pname, ptype = self._parse_param(param)
            if pname and pname not in ("(", ")", ",", "self", "this"):
                params.append((pname, ptype))
        fi = FunctionInfo(
            name=name,
            line_start=line_start,
            line_end=end_line,
            signature=(
                f"function {name}"
                + params_node.text.decode()[:160]
            ),
            metadata=FunctionMetadata(parameters=params),
        )
        functions.append(fi)
        self._php_recovered.append(fi)

    # The by-reference marker's trailing gap is folded into its own
    # gated group and the pre-paren gap is bounded, so no adjacent
    # unbounded repeats with a failable continuation remain (ReDoS-
    # idiom census discipline; the input is a single hostile source
    # line).
    _PHP_LONE_FN_HEADER = re.compile(
        r"function\s+(?:&[ \t]{0,8})?([A-Za-z_\x80-\xff]\w*)[ \t]{0,8}\(",
    )

    def _recover_php_lone_function_token(
        self, kw_node: "Node", functions: list[FunctionInfo],
    ) -> None:
        """Recover a PHP function from a bare ``function`` keyword token.

        Fallback for header runs the sibling matcher cannot stitch
        (name/params absorbed into expression nodes under other
        parents). The name comes from the source line at the token's
        own position — sound for tokens that pass the caller's
        string-ancestry screen: a terminated comment/string keeps its
        text inside its own node, and the re-tokenized debris a broken
        interpolation produces is screened out by ancestry before this
        fallback runs. The span end is deferred
        (``line_end=None``) and resolved by _php_fill_recovered_spans:
        bounding by the next declaration slightly over-covers trailing
        docblocks/interstitial lines, which is the cheap direction —
        it never swallows another declaration line, while dropping the
        function entirely erased it from review scheduling and
        coverage.
        """
        row = kw_node.start_point[0]
        col = kw_node.start_point[1]
        if row >= len(self._source_lines):
            return
        m = self._PHP_LONE_FN_HEADER.match(self._source_lines[row], col)
        if not m:
            # Anonymous closure (``function (...)``) or a header the
            # line does not complete — nothing recoverable.
            return
        name = m.group(1)
        if name in self._seen_names(functions):
            return
        fi = FunctionInfo(
            name=name,
            line_start=row + 1,
            line_end=None,
            signature=self._source_lines[row][col:col + 200].split("{")[0].strip(),
            metadata=FunctionMetadata(),
        )
        functions.append(fi)
        self._php_recovered.append(fi)

    def _php_fill_recovered_spans(
        self, functions: list[FunctionInfo],
    ) -> None:
        """Post-pass for PHP error recovery: fill deferred ends and
        clamp error-inflated parsed spans.

        1. Deferred ends (lone-token recovery): a recovered function's
           span runs to the line before the next declaration (any
           function with a later start), else end of file.
        2. Clamping: when error recovery merges the NEXT declarations
           into a parsed function's body (the parse produced one
           function_definition spanning several real functions), the
           parsed span contains a recovered declaration's start line.
           Clamp the parsed end to the recovered start - 1 — the
           recovered functions own their lines again. Only recovered
           declarations trigger the clamp: legitimately nested named
           functions parse as nested function_definition nodes and
           are never in the recovered set.
        """
        starts = sorted(
            f.line_start for f in functions
            if f.kind == KIND_FUNCTION and f.line_start
        )
        for fi in self._php_recovered:
            if fi.line_end is None:
                pos = bisect.bisect_right(starts, fi.line_start)
                fi.line_end = (
                    starts[pos] - 1 if pos < len(starts)
                    else len(self._source_lines)
                )
        recovered_starts = sorted(
            f.line_start for f in self._php_recovered if f.line_start
        )
        for fn in functions:
            # Clamp EVERY function (parsed or recovered) at the next
            # recovered declaration inside its span: parsed spans can
            # be error-inflated over the recovered functions, and a
            # recovered span's loose-brace count can overshoot into
            # the next fragmented declaration the same way.
            if fn.kind != KIND_FUNCTION:
                continue
            if not fn.line_start or fn.line_end is None:
                continue
            pos = bisect.bisect_right(recovered_starts, fn.line_start)
            if pos < len(recovered_starts) and \
                    recovered_starts[pos] <= fn.line_end:
                fn.line_end = recovered_starts[pos] - 1

    def _recover_c_error_node(self, error_node: "Node", functions: list[FunctionInfo]) -> None:
        """Extract functions from C/C++ ERROR nodes caused by macro annotations.

        Iterative (explicit stack) for the same deep-AST reason as
        ``_walk`` — a fragmented parse can nest ERROR nodes arbitrarily
        deep."""
        seen_names = self._seen_names(functions)
        # (node, containing-subtree end line) — the end line follows the
        # nearest enclosing recovery node, matching the old recursion.
        stack: list[tuple[Any, int]] = [
            (c, error_node.end_point[0] + 1)
            for c in reversed(error_node.children)
        ]
        while stack:
            child, end_line = stack.pop()
            if child.type == "function_declarator":
                name = None
                for sub in child.children:
                    if sub.type == "identifier":
                        name = sub.text.decode()
                        break
                # RESERVED_WORDS here is belt-and-braces: reserved words
                # lex as keyword / primitive_type nodes, never as the
                # `identifier` child read above, so no known input
                # reaches this check — grammar-version drift guard only.
                if name and name not in seen_names and name not in CExtractor.RESERVED_WORDS:
                    functions.append(FunctionInfo(
                        name=name,
                        line_start=child.start_point[0] + 1,
                        line_end=end_line,
                        metadata=FunctionMetadata(visibility=None),
                    ))
                    seen_names.add(name)
            elif child.type == "compound_statement":
                continue
            elif child.named_child_count > 0:
                inner_end = child.end_point[0] + 1
                stack.extend(
                    (c, inner_end) for c in reversed(child.children)
                )

    @staticmethod
    def _index_java_compact_records(root) -> dict:
        """Admit one compact body per record before sharing header metadata.

        Duplicate compact bodies are invalid Java even when the syntax tree
        is clean. Reject their owner rather than amplify one M-component
        header into K copies of metadata. Each tree edge is visited once;
        direct record-body children receive one additional bounded scan.
        """
        owners = {}
        pending = [root]
        while pending:
            node = pending.pop()
            if node.type == "record_declaration":
                body = node.child_by_field_name("body")
                selected = None
                if body is not None and body.type == "class_body":
                    for child in body.named_children:
                        if child.type == "compact_constructor_declaration":
                            if selected is not None:
                                selected = None
                                break
                            selected = child
                    if selected is not None:
                        owners[selected.id] = node
            pending.extend(node.children)
        return owners

    def _extract_function(self, node: "Node", class_name: str | None,
                          attrs: list[str],
                          class_attributes: Sequence[str] = (), *,
                          java_compact_records: dict | None = None,
                          java_interface_visibility: bool = False) -> FunctionInfo | None:
        name = self._get_name(node)
        if not name:
            return None

        if self.language == "go" and not declaration_header_current(node):
            return None
        if self.language == "go":
            from core.inventory._go_names import go_declaration_name
            # Share the same source-bound header policy with call graphs.
            # Errors confined to the body retain their truthful declaration.
            checked_name = go_declaration_name(node, self._source_bytes)
            if checked_name is None or checked_name != name:
                return None

        # Reserved-word gate on the tree-sitter MAIN lane (c/cpp only):
        # preprocessor-fragmented parses can leave a statement keyword as
        # the declarator identifier of a CLEAN function_definition node —
        # an `#ifdef`-wrapped `else if` arm minted `if` identities with
        # multi-KB spans from real corpora, and `if (cond)` under a
        # dangling type line, `MACRO(if)(void)` parenthesized declarators,
        # and `operator int()` routed to the c lane all mint keyword /
        # type names here. tree-sitter can never lex these as identifiers
        # in a VALID parse, so a reserved-word name is always fragment
        # debris. Cost (documented residual): a C-only function literally
        # named a C++ keyword (`new`, `class`) is refused on this lane
        # too — consistent with the regex lane's documented behaviour.
        if self.language in ("c", "cpp") and name in CExtractor.RESERVED_WORDS:
            return None

        if self.language == "java":
            visibility, class_name = self._extract_visibility(
                node, name, class_name, attrs,
                java_interface_visibility=java_interface_visibility)
        else:
            visibility, class_name = self._extract_visibility(node, name, class_name, attrs)
        # C++ out-of-line definitions (``Scanner::parseBody(...)`` in a
        # .cpp, ``inline T Reader::getElement(...)`` in a header) sit at
        # translation-unit level, so the enclosing-class walk never sets
        # class_name and receiver-qualified pins / ``--functions`` specs
        # (``Class.method``) could never match; with same-named overloads
        # in one file the unambiguous-bare-name fallback refuses too, and
        # the function was silently never scheduled for review. Recover
        # the rightmost scope component from the declarator's
        # qualified_identifier (``ns::detail::Reader::getElement``
        # → ``Reader``).
        if class_name is None and self.language in ("c", "cpp"):
            class_name = self._cpp_scope_qualifier(node)
        compact_record = self.language == "java" and node.type == "compact_constructor_declaration"
        if compact_record:
            owner = java_compact_records.get(node.id) if java_compact_records is not None else None
            if owner is None:
                return None
            body = node.parent
            header = owner.child_by_field_name("parameters") if owner is not None else None
            if (node.has_error or body is None or body.type != "class_body"
                    or owner is None or owner.type != "record_declaration"
                    or owner.child_by_field_name("body") != body
                    or self._get_name(owner) != name or header is None or header.has_error):
                return None
            # Admit only complete ordinary component names. The general
            # parameter parser has legacy skip/sentinel rules for other shapes;
            # those must not turn a record header into false canonical arity.
            component_names = []
            for component in header.named_children:
                if component.type in ("line_comment", "block_comment"):
                    continue
                if component.type != "formal_parameter" or component.has_error:
                    return None
                identifier = component.child_by_field_name("name")
                if (identifier is None or identifier.type != "identifier"
                        or identifier.is_missing):
                    return None
                component_names.append(identifier.text.decode())
            parameters = self._extract_parameters(owner)
            if [parameter_name for parameter_name, _type in parameters] != component_names:
                return None
            class_name = name
        else:
            parameters = self._extract_parameters(node)
        return_type = self._extract_return_type(node)

        if compact_record:
            # Semantic parameters belong in metadata, not a fabricated header.
            sig = name
        else:
            param_strs = [f"{n}: {t}" if t else n for n, t in parameters]
            sig = f"{name}({', '.join(param_strs)})"
        if return_type:
            sig += f" -> {return_type}"

        return FunctionInfo(
            name=name,
            line_start=node.start_point[0] + 1,
            line_end=node.end_point[0] + 1,
            signature=sig[:200],  # Truncate long signatures
            metadata=FunctionMetadata(
                class_name=class_name,
                visibility=visibility,
                attributes=attrs,
                return_type=return_type,
                parameters=parameters,
                class_attributes=list(class_attributes),
            ),
        )

    # Declarator wrappers between a C/C++ function_definition node and
    # its function_declarator (pointer/reference returns).
    _CPP_DECL_WRAPPERS = ("pointer_declarator", "reference_declarator")

    def _cpp_scope_qualifier(self, node) -> str | None:
        """Rightmost scope component of an out-of-line C/C++ definition.

        ``void Scanner::parseBody(...)`` parses with the name
        wrapped in a ``qualified_identifier`` under the
        ``function_declarator``; nested qualifications
        (``ns::detail::Reader::f``) nest further
        ``qualified_identifier`` nodes on the name side. The component
        immediately left of the trailing name is the receiver/class
        spelling that pins and labels use (a namespace-qualified free
        function yields its namespace — the same rightmost-qualifier
        rule). None when the definition is unqualified.
        """
        decl = node
        for _ in range(3):  # function_definition → (pointer/ref)* → declarator
            found = None
            for child in decl.children:
                if child.type == "function_declarator":
                    found = child
                    break
                if child.type in self._CPP_DECL_WRAPPERS:
                    found = child
                    break
            if found is None:
                return None
            decl = found
            if decl.type == "function_declarator":
                break
        if decl.type != "function_declarator":
            return None
        qual = next(
            (c for c in decl.children if c.type == "qualified_identifier"),
            None,
        )
        if qual is None:
            return None
        scope = None
        cur = qual
        while cur is not None:
            nested = None
            for c in cur.children:
                if c.type in ("namespace_identifier", "template_type"):
                    text = c.text.decode()
                    scope = text.split("<")[0].strip() or scope
                elif c.type == "qualified_identifier":
                    nested = c
            if nested is None:
                break
            cur = nested
        return scope or None

    def _ts_member_visibility(self, node) -> str | None:
        """TS/JS class-member visibility from an ``accessibility_modifier``
        child (``private`` / ``protected`` / ``public``). TS members are
        PUBLIC by default, so absence ⇒ ``public`` — which is what the
        framework-entry stereotype rule keys on (public methods of a
        container-managed / serialised class are reachable)."""
        if self.language not in ("javascript", "typescript", "tsx"):
            return None
        name_node = node.child_by_field_name("name")
        if name_node is not None and name_node.type == "private_property_identifier":
            return "private"
        for child in node.children:
            if child.type == "accessibility_modifier":
                return child.text.decode().strip()
        return "public"

    def _extract_visibility(self, node, name: str, class_name: str | None,
                            attrs: list[str], *, java_interface_visibility: bool = False,
                            ) -> tuple[str | None, str | None]:
        """Extract visibility and update class_name. Returns (visibility, class_name)."""
        visibility = None

        # TS/JS class members: accessibility_modifier (default public).
        if node.type == "method_definition":
            visibility = self._ts_member_visibility(node)

        # PHP: a method_declaration carries a ``visibility_modifier`` child;
        # methods default to public when none is present.
        if self.language == "php" and node.type == "method_declaration":
            visibility = "public"
            for child in node.children:
                if child.type == "visibility_modifier":
                    visibility = child.text.decode().strip()
                    break

        # Rust: a ``visibility_modifier`` child (``pub`` / ``pub(crate)`` /
        # ``pub(super)``) marks external visibility — the reachability entry
        # signal (``rust_pub``). Default (no modifier) is private-to-module.
        if self.language == "rust" and node.type == "function_item":
            for child in node.children:
                if child.type == "visibility_modifier":
                    visibility = child.text.decode().split("(")[0].strip()
                    break

        # C#: ``modifier`` children carry access keywords; members default to
        # ``private`` (the framework-entry rule keys on public action methods).
        if self.language == "csharp" and node.type in (
            "method_declaration", "constructor_declaration",
        ):
            visibility = "private"
            for child in node.children:
                if child.type == "modifier" and child.text.decode() in (
                    "public", "private", "protected", "internal",
                ):
                    visibility = child.text.decode()
                    break

        # Java: modifiers block contains annotations and access keywords
        for child in node.children:
            if child.type == "modifiers":
                for mod in child.children:
                    if mod.type in ("marker_annotation", "annotation"):
                        attrs.append(mod.text.decode().lstrip("@"))
                    elif mod.type in ("public", "private", "protected", "static"):
                        text = mod.text.decode()
                        if text in ("public", "private", "protected"):
                            visibility = text
                        elif text == "static":
                            visibility = (visibility or "") + " static"
                            visibility = visibility.strip()

        # Only an actual direct interface method receives the implicit public
        # default. Explicit access stays untouched, and a nested/anonymous/class
        # member cannot borrow its enclosing interface's method visibility.
        if (self.language == "java" and node.type == "method_declaration"
                and visibility in (None, "static")
                and java_interface_visibility and not node.has_error):
            body = node.parent
            owner = body.parent if body is not None else None
            if (body is not None and body.type == "interface_body"
                    and owner is not None and owner.type == "interface_declaration"
                    and not owner.has_error
                    and owner.child_by_field_name("body") == body):
                visibility = "public static" if visibility == "static" else "public"

        # C/C++: storage class specifier. Linkage is the entry signal:
        # `static` = internal linkage (not externally callable). It is
        # load-bearing and must NOT be masked by a following `inline` (not a
        # linkage class) — `static inline` is still internal. `extern` takes
        # priority: it means external linkage, and the invalid `extern static`
        # combo is treated as external (the reachability-conservative choice —
        # never under-claim reachability on malformed input).
        specs = [c.text.decode() for c in node.children
                 if c.type == "storage_class_specifier"]
        if "extern" in specs:
            visibility = "extern"
        elif "static" in specs:
            visibility = "static"

        # Go: exported from capitalisation, receiver as class_name
        if self.language == "go":
            if name and name[0].isupper():
                visibility = "exported"
            name_byte = None
            for child in node.children:
                if child.type == "field_identifier" or \
                   (child.type == "identifier" and child.text.decode() == name):
                    name_byte = child.start_byte
                    break
            if name_byte is not None:
                for child in node.children:
                    if child.type == "parameter_list" and child.start_byte < name_byte:
                        receiver_text = child.text.decode().strip("()")
                        parts = receiver_text.split()
                        if parts:
                            class_name = parts[-1].lstrip("*")

        # Lua: ``local function foo()`` has a ``local`` keyword child;
        # ``function foo()`` (no local) is public/global.
        if self.language == "lua":
            has_local = any(
                c.type == "local" for c in node.children
            )
            if has_local:
                visibility = "private"
            # For function_definition (anonymous assigned), check if
            # the enclosing variable_declaration has a ``local`` child.
            elif node.type == "function_definition":
                p = node.parent
                # Walk up: expression_list → assignment_statement →
                # variable_declaration.
                while p is not None and p.type in (
                    "expression_list", "assignment_statement",
                ):
                    p = p.parent
                if p is not None and p.type == "variable_declaration":
                    if any(c.type == "local" for c in p.children):
                        visibility = "private"
                    else:
                        visibility = "public"
                else:
                    visibility = "public"
            else:
                visibility = "public"

        # JS/TS: export statement wrapping
        parent = node.parent
        if parent and parent.type == "export_statement":
            visibility = "exported"

        return visibility, class_name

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

    def _get_name(self, node) -> str | None:
        if self.language == "javascript" and node.type == "method_definition":
            quoted = self._plain_quoted_method_name(node)
            if quoted is not None:
                return quoted
        if self.language == "javascript" and node.type == "arrow_function":
            # Assigned arrows are named by their declarator route. An arrow
            # itself has no declaration name; parameters/body are not names.
            return None
        if self.language == "ruby" and node.type == "singleton_method":
            # Keep only the existing name kinds, from their actual native slot.
            name = node.child_by_field_name("name")
            if (name is not None and name.type in ("identifier", "operator")
                    and not name.has_error and not name.is_missing):
                return name.text.decode()
            return None
        # Lua: function_declaration names can be identifier,
        # dot_index_expression (M.foo), or method_index_expression (C:m).
        if self.language == "lua" and node.type == "function_declaration":
            for child in node.children:
                if child.type == "identifier":
                    return child.text.decode()
                if child.type == "dot_index_expression":
                    # ``function M.foo()`` → "M.foo"
                    return child.text.decode()
                if child.type == "method_index_expression":
                    # ``function C:method()`` → "C.method" (colon → dot)
                    return child.text.decode().replace(":", ".")
        # Lua: function_definition (anonymous) — name from parent assignment.
        if self.language == "lua" and node.type == "function_definition":
            return self._lua_assigned_name(node)
        # Rust: an ``impl`` block associates its methods with the TARGET type
        # — ``impl Foo`` / ``impl Trait for Foo`` / ``impl<T> Box<T>``. The
        # target is the last type node before the body (after ``for`` in a
        # trait impl). Return its simple name so methods read class_name=Foo.
        if self.language == "rust" and node.type == "impl_item":
            target = None
            for c in node.children:
                if c.type == "declaration_list":
                    break  # body — stop before method return types etc.
                if c.type == "type_identifier":
                    target = c.text.decode()
                elif c.type == "generic_type":
                    ti = next((g for g in c.children
                               if g.type == "type_identifier"), None)
                    if ti is not None:
                        target = ti.text.decode()
                elif c.type == "scoped_type_identifier":
                    target = c.text.decode().split("::")[-1].strip()
            return target
        # C#: a method/ctor name is the identifier immediately BEFORE the
        # ``parameter_list`` — the identifiers before THAT are the return type
        # (``IActionResult GetAll()`` → ``GetAll``, not ``IActionResult``).
        if self.language == "csharp" and node.type in (
            "method_declaration", "constructor_declaration",
            "local_function_statement",
        ):
            plist = next(
                (c for c in node.children if c.type == "parameter_list"), None)
            sib = plist.prev_sibling if plist is not None else None
            while sib is not None:
                if sib.type in ("identifier", "name"):
                    return sib.text.decode()
                sib = sib.prev_sibling
        # C#: operator overloads / conversions / indexers have no plain name
        # identifier — synthesise one ("operator+", "operator int", "this[]").
        if self.language == "csharp" and node.type == "indexer_declaration":
            return "this[]"
        if self.language == "csharp" and node.type in (
            "operator_declaration", "conversion_operator_declaration",
        ):
            kids = list(node.children)
            op_i = next((i for i, c in enumerate(kids)
                         if c.type == "operator"), None)
            tail = kids[op_i + 1] if op_i is not None and op_i + 1 < len(kids) \
                else None
            if tail is not None:
                # operator_declaration → "operator+"; conversion → "operator int"
                sep = " " if node.type == "conversion_operator_declaration" else ""
                return "operator" + sep + tail.text.decode()
            return "operator"
        # ``type_identifier`` names a TS class/interface — but in a Java/TS
        # method it's the RETURN TYPE (``public String handle()``), which
        # precedes the method name, so only accept it on a class declaration.
        # Swift: init/deinit carry no name identifier — synthesise.
        if self.language == "swift" and node.type == "init_declaration":
            return "init"
        if self.language == "swift" and node.type == "deinit_declaration":
            return "deinit"
        # Swift: ``extension C`` wraps the target in user_type →
        # type_identifier (one level down, unlike a direct class name).
        if self.language == "swift" and node.type == "class_declaration":
            ut = next((c for c in node.children if c.type == "user_type"), None)
            if ut is not None:
                ti = next((g for g in ut.children
                           if g.type == "type_identifier"), None)
                if ti is not None:
                    return ti.text.decode()
        # Kotlin: secondary constructors carry no name — use the
        # conventional "constructor".
        if self.language == "kotlin" and node.type == "secondary_constructor":
            return "constructor"
        is_class_decl = node.type in (
            "class_declaration", "abstract_class_declaration",
            "interface_declaration",
            "enum_declaration",         # Java enum (methods/constructors inside)
            "class", "module",          # Ruby
            "trait_item",               # Rust: name is the trait type_identifier
            # C++: the class/struct NAME is a type_identifier child; without
            # this the name didn't resolve and inline methods read
            # class_name=None (no CHA / framework / qualname association).
            "class_specifier", "struct_specifier",
            # Swift: protocol name is a type_identifier child.
            "protocol_declaration",
        )
        for child in node.children:
            if child.type in ("identifier", "name"):
                return child.text.decode()
            # Ruby class/module name is a ``constant`` (the first one; a
            # superclass constant is nested inside the ``superclass`` node).
            if child.type == "constant" and is_class_decl:
                return child.text.decode()
            # Ruby operator method: ``def []=`` / ``def <=>`` / ``def +`` — the
            # name is an ``operator`` node, not an identifier. Without this,
            # every Ruby operator method was dropped from the inventory.
            if child.type == "operator":
                return child.text.decode()
            # JS/TS class method names are ``property_identifier`` (safe in any
            # node — no language puts a return type there). Without this, every
            # JS/TS class METHOD was silently dropped from the inventory.
            # ``private_property_identifier`` covers ``#privateMethod()`` —
            # otherwise ES private methods were dropped entirely.
            if child.type in ("property_identifier",
                              "private_property_identifier"):
                return child.text.decode()
            # Swift: function/method names are simple_identifier (no
            # other supported grammar emits that type, so it is safe in
            # the generic loop).
            if child.type == "simple_identifier":
                return child.text.decode()
            if child.type == "type_identifier" and is_class_decl:
                return child.text.decode()
            # C/C++: name is inside function_declarator
            if child.type == "function_declarator":
                return self._get_name(child)
            # C++: ``operator+`` / ``operator==`` / ``operator[]`` etc. — the
            # name is an ``operator_name`` node. Without this, every operator
            # overload was dropped from the inventory entirely (a vuln in
            # operator[] bounds / operator= would be invisible).
            if child.type == "operator_name":
                return child.text.decode()
            # C++ conversion operator: ``operator int()`` / ``operator bool()``
            # — an ``operator_cast`` node. Strip the ``()`` declarator to name
            # it "operator int". Also previously dropped.
            if child.type == "operator_cast":
                return child.text.decode().split("(")[0].strip()
            # C/C++: pointer- or reference-return functions wrap the
            # function_declarator inside a pointer_declarator /
            # reference_declarator. Without these, every `static char
            # *foo(...)`-style decl (surfaced by source_intel E2E on linux
            # net/ rc80211_minstrel_ht_debugfs.c) and every `Foo&
            # operator+(...)` is silently dropped from the inventory.
            if child.type in ("pointer_declarator", "reference_declarator"):
                return self._get_name(child)
            # Go: name is inside field_identifier for methods.
            # C++: same node type covers in-class method declarations
            # (``void f();`` inside a class body has its name as
            # field_identifier rather than identifier).
            if child.type == "field_identifier":
                return child.text.decode()
            # C++: out-of-line method definitions wrap the name in a
            # ``qualified_identifier`` (``Foo::bar``); return the
            # trailing component.
            if child.type == "qualified_identifier":
                # Walk to the rightmost name token. The grammar models
                # nested qualified_identifier with a trailing
                # identifier / field_identifier / destructor_name.
                last_name = None
                cur = child
                while cur is not None:
                    found_nested = False
                    for c in cur.children:
                        if c.type in ("identifier", "field_identifier") or c.type == "destructor_name":
                            last_name = c.text.decode()
                        elif c.type == "qualified_identifier":
                            cur = c
                            found_nested = True
                            break
                    if not found_nested:
                        break
                if last_name:
                    return last_name
            # C++: destructor declaration / definition. ``~Foo()`` —
            # the declarator's child is a ``destructor_name`` whose
            # text includes the tilde.
            if child.type == "destructor_name":
                return child.text.decode()
            # C/C++: pointer return types wrap the declarator in
            # ``pointer_declarator``. Recurse to find the inner name.
            # Same for parenthesized_declarator used in some
            # complex C declarations.
            if child.type in ("pointer_declarator", "parenthesized_declarator"):
                inner = self._get_name(child)
                if inner:
                    return inner
        return None

    def _lua_assigned_name(self, node) -> str | None:
        """Resolve the name of a Lua ``function_definition`` (anonymous function)
        from its enclosing assignment.

        Shapes:
          ``local parse = function(s) ... end``
            → variable_declaration > assignment_statement > variable_list > identifier
          ``M.handler = function(req) ... end``
            → assignment_statement > variable_list > dot_index_expression
        """
        parent = node.parent
        # function_definition sits inside expression_list inside assignment_statement
        if parent is not None and parent.type == "expression_list":
            parent = parent.parent
        if parent is None or parent.type != "assignment_statement":
            return None
        for child in parent.children:
            if child.type == "variable_list":
                for v in child.children:
                    if v.type == "identifier":
                        return v.text.decode()
                    if v.type == "dot_index_expression":
                        return v.text.decode()
                break
        return None

    def _find_child(self, node, types: tuple):
        for child in node.children:
            if child.type in types:
                return child
        return None

    def _extract_parameters(self, node) -> list[tuple[str, str | None]]:
        params: list[tuple[str, str | None]] = []
        for child in node.children:
            if child.type in ("parameters", "formal_parameters", "parameter_list"):
                for param in child.children:
                    name, ptype = self._parse_param(param)
                    if (self.language == "go" and param.type == "parameter_declaration"
                            and not param.has_error and not param.is_missing):
                        # One Go declaration may bind several ordered names to
                        # the same type. Preserve the existing self-name policy.
                        grouped_names = [part.text.decode() for part in param.children
                                         if part.type == "identifier"]
                        if len(grouped_names) > 1:
                            params.extend((group_name, ptype) for group_name in grouped_names
                                          if group_name != "self")
                            continue
                    if (self.language == "java" and child.type == "formal_parameters"
                            and child.has_error):
                        # Recovered header fragments cannot prove a truncated
                        # scalar type when declarator dimensions were lost.
                        ptype = None
                    if (name and name not in ("(", ")", ",", "this")
                            and (name != "self" or self.language == "java")):
                        params.append((name, ptype))
            # C/C++: params are inside function_declarator → parameter_list
            if child.type == "function_declarator":
                params.extend(self._extract_parameters(child))
        return params

    @staticmethod
    def _java_dimension_text(node) -> str | None:
        if node is None:
            return ""
        if node.type != "dimensions" or node.has_error or node.is_missing:
            return None
        kinds = [child.type for child in node.children
                 if child.type not in ("line_comment", "block_comment")]
        if any(kind not in ("[", "]", "annotation", "marker_annotation") for kind in kinds):
            return None
        brackets = [kind for kind in kinds if kind in ("[", "]")]
        if (not brackets or len(brackets) % 2
                or any(kind != ("[" if at % 2 == 0 else "]")
                       for at, kind in enumerate(brackets))):
            return None
        if any(kind in ("annotation", "marker_annotation") for kind in kinds):
            # Keep annotation spelling, including any bracket-like string data.
            return " " + node.text.decode().strip()
        return "[]" * (len(brackets) // 2)

    def _java_array_declarator_type(self, node) -> str | None:
        """Complete only Java array types from real type/declarator dimensions."""
        if node.has_error or node.is_missing:
            return None
        current = node.child_by_field_name("type")
        postfix = node.child_by_field_name("dimensions")
        suffixes = []
        annotated_prefix = False
        while current is not None and current.type == "array_type":
            if current.has_error or current.is_missing:
                return None
            dimensions = current.child_by_field_name("dimensions")
            element = current.child_by_field_name("element")
            rendered = self._java_dimension_text(dimensions)
            if dimensions is None or element is None or rendered is None:
                return None
            annotated_prefix |= any(child.type in ("annotation", "marker_annotation")
                                    for child in dimensions.children)
            suffixes.append(rendered)
            current = element
        if current is None or current.has_error or current.is_missing:
            return None
        rendered_postfix = self._java_dimension_text(postfix)
        if rendered_postfix is None:
            return None
        if postfix is not None:
            # Joining annotated dimensions across the type/declarator split
            # requires dimension-order semantics this inventory does not model.
            annotated_postfix = any(child.type in ("annotation", "marker_annotation")
                                    for child in postfix.children)
            if ((suffixes and (annotated_prefix or annotated_postfix))
                    or current.type == "annotated_type"):
                return None
        base = current.text.decode()
        return base + "".join(reversed(suffixes)) + rendered_postfix if base else None

    def _parse_param(self, node) -> tuple[str | None, str | None]:
        """Extract (name, type) from a parameter node."""
        if node.type in ("identifier", "name"):
            return node.text.decode(), None
        name = None
        ptype = None
        for child in node.children:
            if child.type in ("identifier", "name"):
                name = child.text.decode()
            elif child.type in ("type", "type_identifier", "generic_type",
                                "pointer_type", "array_type", "scoped_type_identifier",
                                "type_annotation", "primitive_type", "sized_type_specifier"):
                ptype = child.text.decode().lstrip(": ")
            # C: pointer declarator wraps the identifier
            elif child.type == "pointer_declarator":
                name = self._get_name(child)
                if ptype:
                    ptype += "*"
        # Fallback: parse the full text for typed params like "String data", "const char *buf"
        if not name and node.type in ("formal_parameter", "parameter_declaration"):
            text = node.text.decode().strip().rstrip(",")
            # Last token is the name (possibly with * prefix)
            parts = text.replace("*", "* ").split()
            if len(parts) >= 2:
                name = parts[-1].lstrip("*")
                ptype = " ".join(parts[:-1]).replace("  ", " ")
        if self.language == "java" and node.type == "formal_parameter":
            declared = node.child_by_field_name("type")
            if ((declared is not None and declared.type == "array_type")
                    or node.child_by_field_name("dimensions") is not None):
                ptype = self._java_array_declarator_type(node)
        # Anonymous parameter (e.g. C `void *` with no identifier,
        # `int(*)(void)` function-pointer typedef, or a forward-
        # declared function whose param has only a type). Pre-fix
        # `name` stayed as the empty string returned by the
        # tree-sitter walk, and downstream callers stored
        # `name=""` into the inventory's parameters list. The
        # resulting param record looked like
        # `{"name": "", "type": "void *"}` — call-graph lookups
        # then string-matched on `param["name"]` and matched the
        # empty-string param against any caller's empty-string
        # arg position, mis-pairing references.
        #
        # Use a positional sentinel `_anon` so consumers can tell
        # "anonymous" apart from "missing field" without a custom
        # null check at every callsite. Multiple anonymous params
        # in the same signature each get the same sentinel — that
        # matches the C semantic (they're indistinguishable
        # without re-emitting positional indices, which we don't
        # do here to keep the parameter shape stable).
        if not name and ptype:
            name = "_anon"
        return name, ptype

    def _extract_return_type(self, node) -> str | None:
        if self.language == "java" and node.type == "method_declaration":
            declared = node.child_by_field_name("type")
            if ((declared is not None and declared.type == "array_type")
                    or node.child_by_field_name("dimensions") is not None):
                return self._java_array_declarator_type(node)
        # Grammar-stamped fields first — they cover the shapes a
        # positional child walk misses (Java/C# generics, C/C++
        # pointer and reference returns): java stamps `type`, c/c++
        # stamp `type` + a `declarator` wrapper chain, c# `returns`,
        # go `result`, python/rust/ts `return_type`.
        base = node.child_by_field_name("type")
        decl = node.child_by_field_name("declarator")
        if base is not None and decl is not None:
            # C/C++: `char *f()` parses as type=char with the stars on
            # the declarator chain — re-attach them.
            suffix = ""
            while decl is not None and decl.type in self._CPP_DECL_WRAPPERS:
                suffix += "*" if decl.type == "pointer_declarator" else "&"
                decl = next(
                    (c for c in decl.children
                     if c.type == "function_declarator"
                     or c.type in self._CPP_DECL_WRAPPERS),
                    None,
                )
            if decl is None or decl.type != "function_declarator":
                # Unrecognised declarator chain — refuse rather than
                # mint a wrong type.
                return None
            text = base.text.decode()
            return f"{text} {suffix}" if suffix else text
        for field in ("return_type", "result", "returns", "type"):
            child = node.child_by_field_name(field)
            if child is not None:
                return child.text.decode().lstrip(": ").strip() or None

        # Positional fallback for grammars without field stamps.
        func_decl_pos = None
        for i, child in enumerate(node.children):
            if child.type in ("function_declarator",):
                func_decl_pos = i
                break

        for i, child in enumerate(node.children):
            # Type node before the function declarator = return type
            if (func_decl_pos is not None and i < func_decl_pos
                    and child.type in ("primitive_type", "type_identifier",
                                       "sized_type_specifier")):
                return child.text.decode()
            # Java/Python/Go: type after params
            if child.type in ("type", "return_type"):
                return child.text.decode().lstrip(": ")
            if func_decl_pos is None and child.type in ("type_identifier", "generic_type",
                                                          "void_type", "pointer_type", "array_type"):
                params_seen = any(c.type in ("parameters", "formal_parameters", "parameter_list")
                                  for c in node.children if c.start_byte < child.start_byte)
                if params_seen:
                    return child.text.decode()
        return None


# Languages ``_ts_language`` has a loader branch for. Probed to build the
# startup banner's grammar list; keep in sync with that branch.
_TS_PROBE_LANGUAGES = (
    "python", "java", "javascript", "typescript", "tsx", "c", "cpp",
    "go", "rust", "csharp", "ruby", "php", "lua", "scala", "kotlin",
    "swift",
)

_cached_ts_languages: list[str] | None = None

#: What a user runs in the RAPTOR folder to add the parsers. Without
#: ``--inexact``, uv removes the packages of every other extra.
GRAMMARS_INSTALL_COMMAND = "uv sync --locked --inexact --extra grammars"


def _get_ts_languages() -> list[str]:
    """Return list of languages with tree-sitter grammars installed. Cached."""
    global _cached_ts_languages
    if _cached_ts_languages is not None:
        return _cached_ts_languages
    if not _TS_AVAILABLE:
        _cached_ts_languages = []
        return []
    # Every language ``_ts_language`` can load. This list drifted behind
    # the loader — cpp, typescript, rust, csharp, ruby and php all had
    # working branches but were absent here, so the startup banner
    # under-reported what the inventory could actually parse. Keep the
    # two in sync when adding a grammar.
    available = [lang for lang in _TS_PROBE_LANGUAGES if _ts_language(lang)]
    _cached_ts_languages = available
    return available


# ---------------------------------------------------------------------------
# Extractor registry and dispatch
# ---------------------------------------------------------------------------

# Regex-based extractors (always available)
_REGEX_EXTRACTORS = {
    'python': PythonExtractor(),
    'javascript': JavaScriptExtractor(),
    'typescript': JavaScriptExtractor(),
    'tsx': JavaScriptExtractor(),
    'csharp': GenericExtractor(),
    'ruby': RubyExtractor(),
    'php': GenericExtractor(),
    'c': CExtractor(),
    'cpp': CExtractor(),
    'java': JavaExtractor(),
    'go': GoExtractor(),
    'lua': LuaExtractor(),
    'perl': PerlExtractor(),
    'shell': ShellExtractor(),
    'objc': ObjCExtractor(),
    'asm': AsmExtractor(),
    'yaml': GitHubWorkflowExtractor(),
    'inc': GenericExtractor(),
}


def extract_functions(
    filepath: str, language: str, content: str, *, _tree_cache: dict | None = None,
) -> list[CodeItem]:
    """Extract functions from a file using the best available extractor.

    Priority: tree-sitter (rich metadata) → Python AST → regex (basic).

    The Python AST path also yields plain ``top_level`` :class:`CodeItem`
    units alongside :class:`FunctionInfo` — the declared return type
    reflects that mixed payload.

    ``_tree_cache`` optionally receives the tree-sitter tree for reuse
    within this operation, using the same source and grammar. Callers
    must treat it as read-only; failures leave no reusable tree.
    """
    # Try tree-sitter first (rich metadata for all languages)
    if _TS_AVAILABLE:
        try:
            extractor = TreeSitterExtractor(language)
            if _tree_cache is None:
                results = extractor.extract(filepath, content)
            else:
                results = extractor.extract(filepath, content, _tree_cache=_tree_cache)
            if results:  # Empty = parse failed, fall through
                return list(results)
        except RecursionError:
            # Subclasses RuntimeError, but means something entirely
            # different: the grammar IS installed and the tree is too
            # deep for a recursive helper. Fall through to regex with
            # an accurate log so the rich-extraction loss is never
            # misattributed to a missing grammar.
            logger.warning(
                "tree-sitter extraction exceeded the recursion limit "
                "for %s; falling back to regex extraction", filepath,
            )
        except RuntimeError:
            pass  # Grammar not installed for this language

    # Python AST (always available, has metadata)
    if language == "python":
        return PythonExtractor().extract(filepath, content)

    # Regex fallback (basic metadata)
    extractor = _REGEX_EXTRACTORS.get(language, GenericExtractor())  # type: ignore[assignment]
    return list(extractor.extract(filepath, content))


def compute_interstitial_items(
    items: list[CodeItem], content: str,
) -> list[CodeItem]:
    """Synthesise ``interstitial`` items for line ranges NOT inside any
    extracted item — the safety net that makes "every meaningful line belongs
    to a CodeItem" true (coverage-layer Decision #2), so non-function code
    (top-level statements, missed globals, file-scope logic) is never invisible
    to coverage. One item per contiguous gap; gaps with no non-blank line are
    skipped (pure blank-line runs aren't worth a coverage unit). Line numbers
    are 1-based, matching the extractors.
    """
    lines = split_lines(content)  # \n model, matching the extractors' line coordinates
    total = len(lines)
    if total == 0:
        return []
    covered = [False] * (total + 2)  # 1-based; index 0 and total+1 unused
    for it in items:
        lo = max(1, it.line_start or 0)
        hi = it.line_end if it.line_end is not None else it.line_start or lo
        for ln in range(lo, min(total, hi) + 1):
            covered[ln] = True

    out: list[CodeItem] = []
    ln = 1
    while ln <= total:
        if covered[ln]:
            ln += 1
            continue
        start = ln
        while ln <= total and not covered[ln]:
            ln += 1
        end = ln - 1
        if any(lines[i - 1].strip() for i in range(start, end + 1)):
            out.append(CodeItem(
                name=f"interstitial:{start}-{end}",
                kind=KIND_INTERSTITIAL,
                line_start=start,
                line_end=end,
            ))
    return out


def extract_items(filepath: str, language: str, content: str,
                  _tree_cache: dict | None = None) -> list[CodeItem]:
    """Extract all code items (functions + globals + macros) from a file.

    Parses with tree-sitter once (if available) and extracts functions,
    globals, and macros from the same parse tree. Falls back to
    AST/regex for functions if tree-sitter is unavailable.

    Args:
        filepath: Source file path, recorded on the extracted items
            and used in failure log messages.
        language: Language name selecting the tree-sitter grammar and
            the AST/regex fallback extractor.
        content: Full source text to parse.
        _tree_cache: If provided, the parsed tree is stored under
            _tree_cache["tree"] for reuse by count_sloc.
    """
    items: list[CodeItem] = []

    # Try tree-sitter: single parse for functions + globals
    ts_parsed = False
    parser_loaded = False
    function_extraction_failed = False
    quality: _ExtractionQuality = {"backend": "ast" if language == "python" else (
        "workflow" if language == "yaml" else "regex"), "parse_errors": False, "failed_phases": []}
    tree = None
    if _TS_AVAILABLE:
        try:
            extractor = TreeSitterExtractor(language)
            parser_loaded = True
            # parse_origin: a budget-abandoned parse must name this
            # file on the run's analysis-gap trail.
            from core.run.gaps import parse_origin
            with parse_origin(filepath):
                tree = extractor.parser.parse(content.encode())
            ts_parsed = True
            quality.update({"backend": "tree-sitter", "parse_errors": tree.root_node.has_error})
        except Exception:
            if parser_loaded:
                quality["failed_phases"].append("parse")
            logger.debug("tree-sitter parse failed, will use regex", exc_info=True)

    if tree is not None:
        # Cache tree for reuse by count_sloc
        if _tree_cache is not None:
            _tree_cache["tree"] = tree

        # Functions from the parse tree
        try:
            functions = extractor.extract(filepath, content, _tree=tree)
            if extractor.refused_named_spans:
                function_extraction_failed = True
                quality["failed_phases"].append("functions")
            if functions:
                items.extend(functions)
        except Exception:
            function_extraction_failed = True
            quality["failed_phases"].append("functions")
            logger.debug("tree-sitter function extraction failed for %s", filepath, exc_info=True)

        # Globals + module-scope executable code from the same parse tree
        try:
            items.extend(_extract_globals_ts(tree.root_node, language))
        except Exception:
            quality["failed_phases"].append("globals")
            logger.debug("tree-sitter globals extraction failed for %s", filepath, exc_info=True)
        try:
            items.extend(_extract_top_level_ts(tree.root_node, language, _content=content))
            items.extend(_extract_initializers_ts(tree.root_node, language))
        except Exception:
            quality["failed_phases"].append("top_level")
            logger.debug("tree-sitter top-level extraction failed for %s", filepath, exc_info=True)
        try:
            items.extend(_extract_c_types_ts(tree.root_node, language))
            if language == "rust":
                items.extend(_extract_rust_types_ts(tree.root_node))
            else:
                items.extend(_extract_named_types_ts(tree.root_node, language))
        except Exception:
            quality["failed_phases"].append("types")
            logger.debug("tree-sitter c-types extraction failed for %s", filepath, exc_info=True)

    # Fallback: functions from AST/regex if tree-sitter didn't produce any
    if not ts_parsed or (not any(i.kind == KIND_FUNCTION for i in items) and (
        function_extraction_failed or (tree is not None and tree.root_node.has_error)
    )):
        quality["backend"] = ("tree-sitter+fallback" if ts_parsed else quality["backend"])
        if language == "python":
            # PythonExtractor (AST) re-derives functions AND top_level; drop any
            # tree-sitter-derived ones first to avoid duplicates (keep globals).
            items = [i for i in items
                     if i.kind not in (KIND_FUNCTION, KIND_TOP_LEVEL, KIND_GLOBAL)]
            python_extractor = PythonExtractor()
            items.extend(python_extractor.extract(filepath, content))
            worker_result = python_extractor.worker_result
            if worker_result is not None:
                quality["backend"] = worker_result.backend + "-worker"
                quality["parse_errors"] = True
                quality["failed_phases"].extend(["functions-resource-fallback", "globals", "top_level"])
                if _tree_cache is not None:
                    _tree_cache["source_limitations"] = ["python-worker-definitions-only", *worker_result.losses]
        else:
            items = [i for i in items if i.kind != KIND_FUNCTION]
            extractor = _REGEX_EXTRACTORS.get(language, GenericExtractor())  # type: ignore[assignment]
            fallback_reasons: tuple[str, ...] = ()
            if ((language == "shell" and isinstance(extractor, ShellExtractor))
                    or (language == "objc" and isinstance(extractor, ObjCExtractor))):
                fallback_items, fallback_reasons = extractor.extract_with_limitations(filepath, content)
                items.extend(fallback_items)
            else:
                items.extend(extractor.extract(filepath, content))
            if _tree_cache is not None and language in ("shell", "perl", "objc", "asm"):
                limitations = [f"{language}-regex-only"]
                if language in ("shell", "objc"):
                    limitations.extend(fallback_reasons)
                elif language == "perl":
                    from .perl_literal import lexical_perl_view
                    limitations.extend(lexical_perl_view(content).reasons)
                _tree_cache["source_limitations"] = limitations

    # C/C++ repair pass: tree-sitter fragmentation from unknown macros
    # (ZEXPORT, ZLIB_INTERNAL, etc.) can leave functions with broken
    # line_end (== line_start) or miss functions entirely (swallowed by
    # cascading parse errors). Use the regex extractor to fill gaps.
    if ts_parsed and language in ("c", "cpp"):
        ts_funcs = {i.name for i in items if i.kind == KIND_FUNCTION}
        broken = {
            i.name for i in items
            if i.kind == KIND_FUNCTION
            and i.line_end is not None
            and i.line_end <= i.line_start
        }
        regex_ext = _REGEX_EXTRACTORS.get(language, GenericExtractor())
        # Run the gap-filling regex over a comment/string-blanked view
        # (newline-preserving, so line numbers agree): the line
        # extractor skips only `#`/`//`-leading lines, so a function
        # commented out with /* */ — ubiquitous in C — minted a
        # phantom item the correctly-parsing tree-sitter never saw
        # (a reviewable checklist unit over dead text, its span
        # overlapping the real function below the comment).
        from core.source.strip import blank_c_noncode
        regex_funcs = regex_ext.extract(  # type: ignore[attr-defined]
            filepath, blank_c_noncode(content))
        # Reserved-word gate at the merge seam (defense in depth): the
        # recognition fix in CExtractor already refuses reserved words,
        # but this append is where a regression would land — on the
        # PRIMARY tree-sitter path the ts lane names the function
        # correctly, so a regex-minted `int` / `void` is never in
        # ts_funcs and would be appended as a phantom identity.
        regex_by_name = {
            f.name: f for f in regex_funcs
            if f.kind == KIND_FUNCTION
            and f.name not in CExtractor.RESERVED_WORDS
        }
        for i, item in enumerate(items):
            if item.kind == KIND_FUNCTION and item.name in broken:
                repair = regex_by_name.get(item.name)
                if repair and repair.line_end and repair.line_end > repair.line_start:
                    items[i] = FunctionInfo(
                        name=item.name,
                        line_start=item.line_start,
                        line_end=repair.line_end,
                        signature=item.signature or repair.signature,  # type: ignore[attr-defined]
                        metadata=item.metadata or repair.metadata,  # type: ignore[attr-defined]
                    )
        for name, rfn in regex_by_name.items():
            if name not in ts_funcs:
                items.append(rfn)

    # C/C++/ObjC macro extraction (regex — tree-sitter doesn't parse
    # the preprocessor; Objective-C is a C superset with the same #define
    # replication hazard)
    if language in ("c", "cpp", "objc"):
        items.extend(_extract_macros_regex(content))

    _disambiguate_declarations(items)
    if _tree_cache is not None:
        _tree_cache["extraction"] = quality
    return items


_TOP_LEVEL_LANGS = ("python", "javascript", "typescript", "tsx", "ruby", "lua")
_CALL_NODE_TYPES = ("call", "call_expression")
_ASSIGN_NODE_TYPES = ("assignment", "assignment_expression", "augmented_assignment")


def _ts_contains_call(node, depth: int = 0, *, _language: str | None = None) -> bool:
    stack = [node]
    while stack:
        current = stack.pop()
        if current.type in ("function_definition", "function_declaration", "function_item",
                            "method", "singleton_method", "method_definition", "arrow_function"):
            continue
        # Native Python candidates remain conservative until the exact-source
        # AST admission below separates eager lambda defaults from deferred
        # bodies. Other languages and the legacy helper default stay unchanged.
        if current.type == "lambda" and _language != "python":
            continue
        if current.type in _CALL_NODE_TYPES or current.type in ("function_call", "method_invocation", "invocation_expression"):
            return True
        stack.extend(current.named_children)
    return False


# Extra AST admission is optional: cap duplicate parsing work on large native
# files; over-cap sources retain the legacy native candidate classification.
_PYTHON_TOP_LEVEL_AST_MAX_BYTES = 256 * 1024


def _extract_top_level_ts(root_node, language: str, *,
                          _content: str | None = None) -> list[CodeItem]:
    """Module-scope executable statements (run at import) as ``top_level`` items
    — a root-level ``expression_statement`` containing a call but not an
    assignment (assignments are globals). Captures the security-relevant case
    (``os.system(...)`` / ``eval(...)`` at module scope) as a named, reviewable
    unit instead of anonymous interstitial. Script-like languages only."""
    if language not in _TOP_LEVEL_LANGS:
        return []
    python_expr_decisions: dict[tuple[int, int], list[bool]] | None = None
    if (language == "python" and type(_content) is str
            and len(_content) <= _PYTHON_TOP_LEVEL_AST_MAX_BYTES):
        try:
            encoded = _content.encode("utf-8")
            if (len(encoded) <= _PYTHON_TOP_LEVEL_AST_MAX_BYTES
                    and root_node.type == "module" and not root_node.has_error
                    and root_node.text == encoded
                    and b"\r" not in encoded.replace(b"\r\n", b"")):
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", SyntaxWarning)
                    parsed = ast.parse(_content)
                # AST columns count UTF8 bytes. LF offsets retain original
                # CRLF bytes; bare CR line models remain unsupported here.
                raw_lines = encoded.split(b"\n")
                starts = [0]
                for raw_line in raw_lines[:-1]:
                    starts.append(starts[-1] + len(raw_line) + 1)
                python_expr_decisions = {}
                admission = PythonExtractor()
                for expression in parsed.body:
                    if not isinstance(expression, ast.Expr):
                        continue
                    row = expression.lineno
                    end_row = expression.end_lineno
                    col = expression.col_offset
                    end_col = expression.end_col_offset
                    if (type(row) is not int or type(end_row) is not int
                            or type(col) is not int or type(end_col) is not int
                            or not 1 <= row <= end_row <= len(raw_lines)
                            or not 0 <= col <= len(raw_lines[row - 1].removesuffix(b"\r"))
                            or not 0 <= end_col <= len(raw_lines[end_row - 1].removesuffix(b"\r"))):
                        continue
                    span = (starts[row - 1] + col, starts[end_row - 1] + end_col)
                    if not 0 <= span[0] < span[1] <= len(encoded):
                        continue
                    # Reuse the original admission rule on this genuine parsed
                    # expression; the Module wrapper adds no source evidence.
                    accepted = bool(admission._top_level_items(
                        ast.Module(body=[expression], type_ignores=[])))
                    python_expr_decisions.setdefault(span, []).append(accepted)
        except (SyntaxError, ValueError, RecursionError, UnicodeError):
            # Missing AST support cannot prove a native candidate deferred.
            python_expr_decisions = None
    out: list[CodeItem] = []
    for child in root_node.children:
        runtime_container = language == "python" and child.type in ("class_definition", "decorated_definition") or (
            language == "ruby" and child.type in ("class", "module", "singleton_class"))
        if not runtime_container and child.type not in ("expression_statement", "call", "function_call", "if_statement",
                              "try_statement", "for_statement", "while_statement", "with_statement",
                              "if", "unless", "case", "begin", "for", "while", "repeat_statement"):
            continue
        if any(c.type in _ASSIGN_NODE_TYPES for c in child.children):
            continue
        if _ts_contains_call(child, _language=language):
            decisions = (python_expr_decisions.get((child.start_byte, child.end_byte), [])
                         if python_expr_decisions is not None else [])
            # Only one exact source-span decision can refuse this candidate.
            # Unmatched or ambiguous geometry retains legacy native behavior.
            if len(decisions) == 1 and decisions[0] is False:
                continue
            out.append(CodeItem(
                name=f"top_level:{child.start_point[0] + 1}",
                kind=KIND_TOP_LEVEL,
                line_start=child.start_point[0] + 1,
                line_end=child.end_point[0] + 1,
            ))
    return out


def _extract_initializers_ts(root, language):
    if language not in ("java", "javascript", "typescript", "tsx"):
        return []
    result = []
    stack = [root]
    while stack:
        node = stack.pop()
        initializer = node.type in ("static_initializer", "class_static_block") or (
            language == "java" and node.type == "block" and node.parent is not None
            and node.parent.type == "class_body")
        if initializer:
            owner = _declaration_scope(node)
            result.append(CodeItem(name=f"{owner}::initializer:{node.start_point[0] + 1}:{node.start_point[1]}",
                                   kind=KIND_TOP_LEVEL, line_start=node.start_point[0] + 1,
                                   line_end=node.end_point[0] + 1))
        else:
            stack.extend(reversed(node.named_children))
    return result


# Descend declaration scopes only: never function bodies, initializers, or
# arbitrary expression trees. In particular C# fields live below namespaces
# and type bodies, and Rust constants can live inside inline modules/impls.
_GLOBAL_SCOPE_TYPES = {
    "python": ("if_statement", "elif_clause", "else_clause", "for_statement",
               "while_statement", "try_statement", "except_clause", "finally_clause",
               "with_statement", "match_statement", "case_clause", "class_definition", "block"),
    "go": ("type_declaration",),
    "javascript": ("export_statement", "class_declaration", "class_body"),
    "typescript": ("export_statement", "internal_module", "module", "statement_block", "class_declaration", "class_body"),
    "tsx": ("export_statement", "internal_module", "module", "statement_block", "class_declaration", "class_body"),
    "c": ("linkage_specification", "declaration_list", "preproc_if", "preproc_ifdef",
          "preproc_else", "preproc_elif", "preproc_elifdef"),
    "cpp": ("namespace_definition", "linkage_specification", "declaration_list",
            "preproc_if", "preproc_ifdef", "preproc_else", "preproc_elif", "preproc_elifdef"),
    "java": ("class_declaration", "interface_declaration", "enum_declaration",
             "record_declaration", "class_body", "interface_body", "enum_body",
             "enum_body_declarations"),
    "rust": ("mod_item", "impl_item", "trait_item", "foreign_mod_item", "declaration_list"),
    "csharp": ("namespace_declaration", "class_declaration", "struct_declaration",
               "interface_declaration", "record_declaration", "declaration_list"),
    "ruby": ("class", "module", "singleton_class", "body_statement",
             "if", "unless", "then", "elsif", "else", "case", "when",
             "begin", "rescue", "ensure", "for", "while", "until"),
    "php": ("namespace_definition", "compound_statement", "class_declaration",
            "interface_declaration", "trait_declaration", "enum_declaration",
            "declaration_list", "if_statement", "else_if_clause", "else_clause",
            "for_statement", "foreach_statement", "while_statement", "do_statement",
            "switch_statement", "switch_block", "case_statement", "default_statement",
            "try_statement", "catch_clause", "finally_clause", "declare_statement"),
    "kotlin": ("class_declaration", "object_declaration", "companion_object", "class_body"),
    "swift": ("class_declaration", "protocol_declaration", "class_body", "protocol_body"),
    "scala": ("package_clause", "package_body", "class_definition", "object_definition",
              "trait_definition", "template_body"),
}


def _declaration_scope(node) -> str:
    """Lexical owners, never initializer expressions or an inferred receiver."""
    parts = []
    parent = node.parent
    while parent is not None:
        if parent.type in {
            "mod_item", "impl_item", "trait_item", "namespace_definition",
            "namespace_declaration", "internal_module",
            "class_declaration", "struct_declaration", "record_declaration",
            "interface_declaration", "enum_declaration", "class", "module",
            "object_definition", "class_definition", "trait_definition",
            "object_declaration", "protocol_declaration", "class_specifier",
            "struct_specifier", "union_specifier",
        }:
            name = parent.child_by_field_name("name")
            if name is None and parent.type == "impl_item":
                name = parent.child_by_field_name("type")
            if name is not None:
                parts.append(name.text.decode())
        parent = parent.parent
    return "::".join(reversed(parts))


def _disambiguate_declarations(items: list[CodeItem]) -> None:
    """Keep unique legacy names, qualify colliding named declarations.

    Same-scope conditional definitions use a source-site suffix. Consumers
    must never choose the last of several bare-name matches as review authority.
    """
    from collections import Counter

    counts = Counter(item.name for item in items)
    scopes = Counter((item.name, item.scope) for item in items)
    used = {item.name for item in items}
    for item in items:
        if counts[item.name] <= 1 or item.kind not in (KIND_CLASS, KIND_GLOBAL, KIND_DECLARATION):
            continue
        name = f"{item.scope}::{item.name}" if item.scope else item.name
        candidate = name
        if candidate in used or scopes[item.name, item.scope] > 1:
            candidate = f"{name}@{item.line_start}"
        ordinal = 2
        while candidate in used:
            candidate = f"{name}@{item.line_start}#{ordinal}"
            ordinal += 1
        item.name = candidate
        used.add(candidate)


def _js_binding_names(node):
    if node.type in ("identifier", "shorthand_property_identifier_pattern"):
        yield node.text.decode()
    elif node.type in ("pair_pattern", "assignment_pattern", "object_assignment_pattern"):
        target = node.child_by_field_name("value" if node.type == "pair_pattern" else "left")
        if target is not None:
            yield from _js_binding_names(target)
    elif node.type in ("array_pattern", "object_pattern", "rest_pattern"):
        for child in node.named_children:
            yield from _js_binding_names(child)


def _extract_named_types_ts(root_node, language: str) -> list[CodeItem]:
    """Named layouts/aliases/contracts, separately from method containers."""
    types = {
        "cpp": {"alias_declaration": "alias"},
        "go": {"type_spec": "layout", "type_alias": "alias"},
        "typescript": {"interface_declaration": "contract", "type_alias_declaration": "alias",
                       "enum_declaration": "layout", "class_declaration": "container"},
        "tsx": {"interface_declaration": "contract", "type_alias_declaration": "alias",
                "enum_declaration": "layout", "class_declaration": "container"},
        "csharp": {"struct_declaration": "layout", "enum_declaration": "layout",
                   "record_declaration": "layout", "class_declaration": "container",
                   "interface_declaration": "contract"},
        "java": {"enum_declaration": "layout", "record_declaration": "layout",
                 "class_declaration": "container", "interface_declaration": "contract"},
        "swift": {"class_declaration": "container", "protocol_declaration": "contract",
                  "typealias_declaration": "alias"},
        "kotlin": {"type_alias": "alias", "class_declaration": "container"},
        "scala": {"type_definition": "alias", "class_definition": "container",
                  "trait_definition": "contract"},
    }.get(language, {})
    out = []
    for node in _global_scope_nodes(root_node, language, type_scopes=True):
        role = types.get(node.type)
        if role is None:
            continue
        name = node.child_by_field_name("name")
        if name is None:
            name = next((c for c in node.named_children
                         if c.type in ("type_identifier", "simple_identifier", "identifier")), None)
        if name is None:
            continue
        if language == "swift" and any(c.type in ("struct", "enum") for c in node.children):
            role = "layout"
        if language == "kotlin" and any(
            c.type == "modifiers" and any(m.text in (b"enum", b"data") for m in c.named_children)
            for c in node.named_children
        ):
            role = "layout"
        if language == "go":
            value = node.child_by_field_name("type")
            if value is not None and value.type in ("struct_type", "interface_type"):
                role = "layout" if value.type == "struct_type" else "contract"
        out.append(CodeItem(name=name.text.decode(), kind=KIND_CLASS,
                            line_start=node.start_point[0] + 1,
                            line_end=node.end_point[0] + 1,
                            declaration_role=role, scope=_declaration_scope(node)))
    return out


def _global_scope_nodes(root_node, language: str, *, type_scopes: bool = False):
    """Yield file/type-scope declarations in source order, excluding locals."""
    scopes = _GLOBAL_SCOPE_TYPES.get(language, ())
    if type_scopes and language in ("c", "cpp"):
        scopes += ("class_specifier", "struct_specifier", "union_specifier",
                   "field_declaration_list", "template_declaration")
    stack = list(reversed(root_node.named_children))
    while stack:
        node = stack.pop()
        yield node
        if node.type in scopes:
            stack.extend(reversed(node.named_children))


def _declaration_start_line(node, language: str) -> int:
    # Rust outer attributes are siblings, not children of the item they
    # describe. Keep repr(C), cfg, etc. in the named review span.
    start = node.start_point[0] + 1
    if language == "rust":
        previous = node.prev_named_sibling
        while previous is not None and previous.type in ("attribute_item", "line_comment", "block_comment"):
            if previous.type == "attribute_item":
                start = previous.start_point[0] + 1
            previous = previous.prev_named_sibling
    return start


def _extract_rust_types_ts(root_node) -> list[CodeItem]:
    """Index named Rust layouts/aliases independently of method containers."""
    out = []
    for node in _global_scope_nodes(root_node, "rust"):
        if node.type not in ("struct_item", "enum_item", "union_item", "type_item", "trait_item"):
            continue
        name = node.child_by_field_name("name")
        if name is not None:
            out.append(CodeItem(name=name.text.decode(), kind=KIND_CLASS,
                                line_start=_declaration_start_line(node, "rust"),
                                line_end=node.end_point[0] + 1,
                                declaration_role="alias" if node.type == "type_item" else (
                                    "contract" if node.type == "trait_item" else "layout"),
                                scope=_declaration_scope(node)))
    return out


def _extract_globals_ts(root_node, language: str) -> list[CodeItem]:
    """Extract global variables/constants from a tree-sitter parse tree."""
    globals_found: list[CodeItem] = []

    # Node types for global declarations per language
    global_types = {
        "python": ("expression_statement", "assignment"),
        "javascript": ("lexical_declaration", "variable_declaration", "field_definition"),
        "typescript": ("lexical_declaration", "variable_declaration", "public_field_definition"),
        "tsx": ("lexical_declaration", "variable_declaration", "public_field_definition"),
        "c": ("declaration",),
        "cpp": ("declaration",),
        "java": ("field_declaration",),
        "go": ("var_declaration", "const_declaration"),
        "rust": ("const_item", "static_item"),
        "csharp": ("field_declaration",),
        "ruby": ("assignment",),
        "php": ("const_declaration", "property_declaration", "expression_statement"),
        "kotlin": ("property_declaration",),
        "swift": ("property_declaration",),
        "lua": ("assignment_statement", "variable_declaration"),
        "scala": ("val_definition", "var_definition", "val_declaration", "var_declaration"),
    }

    target_types = global_types.get(language, ())

    scan_nodes = _global_scope_nodes(root_node, language)

    # C/C++ error recovery can hoist FUNCTION-BODY content to the root:
    # an unparseable construct inside a body (e.g. a block-statement
    # macro) fragments the tree, the function_definition wrapper is
    # lost, and every local-variable declaration of the body surfaces
    # as a root-level `declaration` node. Emitting those as globals
    # turned each local of an affected function into a separate
    # checklist item that consumed full review effort. Real file-scope
    # C declarations start at column 0 in practice, hoisted locals keep
    # their body indentation — so on a fragmented parse (root carries
    # an error), skip indented root-level declarations. Pristine parses
    # are unaffected.
    c_fragmented = (
        language in ("c", "cpp") and getattr(root_node, "has_error", False)
    )

    for child in scan_nodes:
        if child.type not in target_types:
            continue

        if c_fragmented and child.start_point[1] > 0:
            logger.debug(
                "skipping indented root-level declaration at line %d: "
                "fragmented parse, likely a hoisted function-body local",
                child.start_point[0] + 1,
            )
            continue

        # Only file/type-scope declarations, never function-local bindings.
        # Emit ONE CodeItem per spec for languages that allow grouped
        # declarations. Pre-fix `_global_name` returned a single
        # name even for `var ( a int; b string; c bool )` — only
        # `a` made it into the inventory; `b`, `c` were silently
        # dropped. `_global_names` (plural) yields every name in
        # the declaration. Falls back to the single-name path for
        # languages where multi-spec isn't a thing.
        kind = KIND_GLOBAL
        if language in ("c", "cpp"):
            kind = _c_declaration_kind(child, language)
        names = _global_names(child, language)
        globals_found.extend(CodeItem(
                    name=name,
                    kind=kind,
                    line_start=_declaration_start_line(child, language),
                    line_end=child.end_point[0] + 1,
                    scope=_declaration_scope(child),
                ) for name in names if name)

    return globals_found


_RECORD_BODY_TYPES = ("field_declaration_list", "enumerator_list")


def _specifier_tag_name(spec) -> str | None:
    """Tag name of a struct/union/enum/class specifier that *defines* a type
    (has a body). Returns None for a forward declaration / use of an existing
    type (no body) or an anonymous specifier (no tag — a typedef names it
    instead, handled via ``_typedef_name``)."""
    if not any(b.type in _RECORD_BODY_TYPES for b in spec.children):
        return None
    for b in spec.children:
        if b.type == "type_identifier":
            return b.text.decode()
    return None


def _typedef_name(node: "Node") -> str | None:
    """The new type name introduced by a C/C++ ``type_definition`` (typedef).
    ``typedef struct {…} Foo;`` -> ``Foo``; ``typedef int (*cb)(int);`` -> ``cb``.
    """
    decl = node.child_by_field_name("declarator")
    if decl is not None:
        if decl.type in ("type_identifier", "identifier"):
            return decl.text.decode()  # type: ignore[union-attr]
        inner = _c_declarator_name(decl)
        if inner:
            return inner
    # Fallback: a direct type_identifier child (not nested in a specifier).
    for c in node.children:
        if c.type in ("type_identifier", "identifier"):
            return c.text.decode()  # type: ignore[union-attr]
    return None


def _extract_c_types_ts(root_node, language: str) -> list[CodeItem]:
    """File-scope C/C++ type definitions as ``class``-kind items: ``typedef``s
    and named struct/union/enum (and C++ class) *definitions*. Without these a
    header of type declarations collapses to anonymous interstitial. Forward
    declarations and uses of existing types (no body) are not definitions and
    are skipped; the type's tag is the item name (the typedef name for an
    anonymous record). A ``struct Foo {…} g;`` yields BOTH the type ``Foo``
    here and the global ``g`` via ``_extract_globals_ts`` — both are real."""
    if language not in ("c", "cpp"):
        return []
    specifiers = ("struct_specifier", "union_specifier", "enum_specifier")
    if language == "cpp":
        specifiers = specifiers + ("class_specifier",)  # type: ignore[assignment]
    out: list[CodeItem] = []
    for child in _global_scope_nodes(root_node, language, type_scopes=True):
        name = None
        if child.type == "type_definition":
            names = [_c_declarator_name(c) or (c.text.decode() if c.type == "type_identifier" else "")
                     for c in child.children_by_field_name("declarator")]
            for alias in filter(None, names):
                out.append(CodeItem(name=alias, kind=KIND_CLASS,
                                    line_start=child.start_point[0] + 1,
                                    line_end=child.end_point[0] + 1, declaration_role="alias",
                                    scope=_declaration_scope(child)))
            continue
        elif child.type == "declaration":
            name = next(
                (_specifier_tag_name(c) for c in child.children
                 if c.type in specifiers and _specifier_tag_name(c)),
                None,
            )
        elif child.type in specifiers:
            name = _specifier_tag_name(child)
        if name:
            spec = child if child.type in specifiers else next(
                (c for c in child.named_children if c.type in specifiers), None)
            role = "layout"
            if spec is not None and spec.type == "class_specifier":
                body = spec.child_by_field_name("body")
                members = body.named_children if body is not None else []
                has_state = any(c.type == "field_declaration" and any(
                    _c_declarator_entity(d)[0] == "variable"
                    for d in c.children_by_field_name("declarator")) for c in members)
                has_base = any(c.type == "base_class_clause" for c in spec.named_children)
                has_virtual = any(b"virtual" in c.text.split() for c in members)
                role = "layout" if has_state or has_base or has_virtual else "container"
            out.append(CodeItem(
                name=name,
                kind=KIND_CLASS,
                line_start=child.start_point[0] + 1,
                line_end=child.end_point[0] + 1,
                declaration_role=role,
                scope=_declaration_scope(child),
            ))
    return out


def _global_names(node, language: str):
    """Yield every global name in a declaration node.

    Most languages only declare one global per node — for those, the
    legacy `_global_name` single-result is fine. Go's `var ( ... )`
    and `const ( ... )` blocks declare multiple specs in a single
    syntactic node; this helper yields every spec's name.

    Python's chained assignment (`A = B = 1`) is a single
    `assignment` node with multiple identifier children on the LHS
    before the value. Pre-fix `_global_name` returned only the first
    identifier ("A"), so chained constants were silently
    half-recorded — `B` never made the inventory and downstream
    coverage / lookup tools couldn't find it.
    """
    if language == "go":
        for child in node.children:
            if child.type in {"var_spec", "const_spec"}:
                for sub in child.children:
                    if sub.type == "identifier":
                        yield sub.text.decode()
        return

    if language == "python":
        target = node
        if target.type == "expression_statement":
            target = next((c for c in target.named_children if c.type == "assignment"), None)
        while target is not None and target.type == "assignment":
            left = target.child_by_field_name("left")
            if left is not None:
                yield from _binding_names(left, ("identifier",), (
                    "pattern_list", "tuple_pattern", "list_pattern", "list_splat_pattern"))
            target = target.child_by_field_name("right")
        return

    if language in ("c", "cpp"):
        yield from _c_global_names(node)
        return

    if language in ("javascript", "typescript", "tsx"):
        if node.type in ("field_definition", "public_field_definition"):
            name = node.child_by_field_name("property") or node.child_by_field_name("name")
            if name is not None:
                yield name.text.decode()
            return
        for child in node.named_children:
            if child.type == "variable_declarator":
                pattern = child.child_by_field_name("name")
                if pattern is not None:
                    yield from _js_binding_names(pattern)
        return

    if language == "rust":
        name = node.child_by_field_name("name")
        if name is not None and name.text != b"_":
            yield name.text.decode()
        return

    if language in ("csharp", "java"):
        for declaration in ([node] if language == "java" else node.named_children):
            if declaration.type in ("variable_declaration", "field_declaration"):
                for declarator in declaration.named_children:
                    if declarator.type == "variable_declarator":
                        name = declarator.child_by_field_name("name")
                        if name is not None:
                            yield name.text.decode()
        return

    if language == "php":
        for child in node.named_children:
            if child.type == "const_element":
                name = next((c for c in child.named_children if c.type == "name"), None)
            elif child.type == "property_element":
                name = child.child_by_field_name("name")
            elif child.type == "assignment_expression":
                name = child.child_by_field_name("left")
                if name is not None:
                    yield from _binding_names(name, ("variable_name",), ("list_literal",))
                continue
            else:
                continue
            if name is not None:
                yield name.text.decode()
        return

    if language == "ruby":
        left = node.child_by_field_name("left")
        if left is not None:
            yield from _binding_names(left, ("constant", "global_variable", "class_variable", "instance_variable",
                                                  "identifier", "scope_resolution"),
                                      ("left_assignment_list", "rest_assignment"))
        return

    if language == "kotlin":
        for child in node.named_children:
            if child.type in ("variable_declaration", "multi_variable_declaration"):
                yield from _binding_names(child, ("identifier",),
                                          ("variable_declaration", "multi_variable_declaration"))
        return

    if language == "swift":
        for child in node.named_children:
            if child.type == "pattern":
                yield from _binding_names(child, ("simple_identifier",), ("pattern",))
        return

    if language == "lua":
        assignment = node
        if node.type == "variable_declaration":
            assignment = next((c for c in node.named_children if c.type == "assignment_statement"), node)
        for child in assignment.named_children:
            if child.type == "variable_list":
                # A table-field assignment does not declare the table itself.
                yield from (c.text.decode() for c in child.named_children if c.type == "identifier")
        return

    if language == "scala":
        pattern = node.child_by_field_name("pattern")
        if pattern is not None:
            yield from _binding_names(pattern, ("identifier",), ("tuple_pattern", "capture_pattern", "identifiers"))
        return

    # Other languages: defer to the single-name function.
    name = _global_name(node, language)
    if name:
        yield name


def _binding_names(node, identifiers: tuple[str, ...], wrappers: tuple[str, ...]):
    """Read only declaration patterns, not RHS identifiers or type names."""
    stack = [node]
    while stack:
        current = stack.pop()
        if current.type in identifiers:
            name = current.text.decode()
            if name != "_":
                yield name
        elif current.type in wrappers:
            stack.extend(reversed(current.named_children))


# Named node types an initializer may contain and still be pure data.
# Anything OUTSIDE this allowlist (call_expression, new_expression,
# binary_expression, cast_expression, sizeof_expression, lambdas, ...)
# keeps the item a reviewable global — unknown shapes stay reviewable.
_C_INERT_INIT_TYPES = frozenset({
    "initializer_list", "initializer_pair",
    "field_designator", "subscript_designator",
    "number_literal", "char_literal", "character",
    "string_literal", "concatenated_string", "string_content",
    "escape_sequence",
    "true", "false", "null", "nullptr",
    "identifier", "field_identifier",
    "pointer_expression",   # &handler in function-pointer tables
    "comment",
})


def _c_init_is_inert(node, depth: int = 0) -> bool:
    """True when an initializer subtree is provably pure data — every
    named node is on the ``_C_INERT_INIT_TYPES`` allowlist. Unnamed
    tokens (punctuation, ``&``, braces) carry no semantics of their
    own and are skipped."""
    if depth > 32:
        return False
    if node.is_named and node.type not in _C_INERT_INIT_TYPES:
        return False
    return all(_c_init_is_inert(c, depth + 1) for c in node.children)


def _c_declaration_kind(node, language: str) -> str:
    """Classify a file-scope C/C++ ``declaration`` node.

    ``KIND_DECLARATION`` for the provably-inert shapes: an ``extern``
    declaration without an initializer, and (C only) a declaration with
    no initializer or with a pure-data initializer (literals,
    identifiers, initializer lists — e.g. a const function-pointer
    table). These are not reviewable code; a reviewer has nothing to
    review but the type and the name.

    Everything else stays ``KIND_GLOBAL``. C++ is deliberately
    conservative: ``Foo bar;`` / ``Foo bar = {...};`` can run a
    constructor at start-up, so only extern-without-initializer is
    reclassified there. When in doubt the item stays reviewable.
    """
    inits = [c for c in node.children if c.type == "init_declarator"]
    is_extern = any(
        c.type == "storage_class_specifier" and c.text == b"extern"
        for c in node.children
    )
    if is_extern and not inits:
        return KIND_DECLARATION
    if language != "c":
        return KIND_GLOBAL
    if not inits:
        return KIND_DECLARATION
    for init in inits:
        value = init.child_by_field_name("value")
        if value is not None and not _c_init_is_inert(value):
            return KIND_GLOBAL
    return KIND_DECLARATION


def _c_global_names(node):
    """Yield every declared name in a C/C++ ``declaration`` node.

    Handles multi-declarator declarations (``int a, b, c;``) where only the
    first name was captured before (``_c_declarator_name`` on the whole node
    stops at the first identifier). A bare function prototype (``int foo(int);``
    — a ``function_declarator`` child) declares no variable, so it yields
    nothing; its definition is captured as a function elsewhere.
    """
    for child in node.children_by_field_name("declarator"):
        kind, name = _c_declarator_entity(child)
        if kind == "variable" and name:
            yield name


def _c_declarator_entity(node):
    """Identify the binding nearest the declared name, never parameter/RHS names.

    A function-pointer variable has a pointer/array next to its identifier;
    a prototype (including a function returning a pointer) has a function
    declarator next to it. Outer wrapper order alone cannot distinguish them.
    """
    binding = "variable"
    for _ in range(128):
        if node.type in ("identifier", "field_identifier", "type_identifier"):
            return binding, node.text.decode()
        if node.type == "function_declarator":
            binding = "function"
        elif node.type in ("pointer_declarator", "array_declarator", "reference_declarator"):
            binding = "variable"
        child = node.child_by_field_name("declarator")
        if child is None:
            child = next((c for c in node.named_children if c.type.endswith("_declarator")
                          or c.type in ("identifier", "field_identifier", "type_identifier")), None)
        if child is None:
            return "", None
        node = child
    raise RuntimeError("C declarator nesting exceeds the extraction limit")


def _c_declarator_name(node, depth: int = 0) -> str | None:
    """Descend C/C++ declarator wrappers to the declared identifier. Returns the
    first identifier found, or None.

    For ``init_declarator`` only the declarator side is followed, never the RHS
    init value — otherwise ``int (*handler)(int) = foo;`` would return the
    initializer ``foo`` (the declared name ``handler`` is nested in the
    function-pointer declarator). The pointer/parenthesized recursion still
    reaches the real name (function-pointer *variables* declare a name;
    plain function prototypes are rejected earlier by the function_declarator
    guard on the declaration's direct children)."""
    if depth > 6:
        return None
    if node.type in ("identifier", "type_identifier"):            # the declarator IS the name
        return node.text.decode()
    for child in node.children:
        if child.type in ("identifier", "type_identifier"):
            return child.text.decode()
        if child.type == "init_declarator":
            decl = child.child_by_field_name("declarator")
            if decl is None and child.children:
                decl = child.children[0]
            name = _c_declarator_name(decl, depth + 1) if decl is not None else None
            if name:
                return name
        elif child.type in ("array_declarator", "pointer_declarator",
                            "parenthesized_declarator", "function_declarator"):
            name = _c_declarator_name(child, depth + 1)
            if name:
                return name
    return None


def _global_name(node, language: str) -> str | None:
    """Extract the name from a global declaration node."""
    if language == "python":
        # assignment: NAME = ...
        # Heuristic: only capture ALL_CAPS (constants like MAX_SIZE) and
        # TitleCase (class-like globals like MyConfig). Lowercase assignments
        # (x = 1) are too noisy — most are local-style module variables.
        if node.type == "expression_statement":
            for child in node.children:
                if child.type == "assignment":
                    return _global_name(child, language)
        if node.type == "assignment":
            left = node.children[0] if node.children else None
            if left and left.type == "identifier":
                name = left.text.decode()
                if name.isupper() or (name[0].isupper() and not name.islower()):
                    return name
        return None

    if language in ("javascript", "typescript", "tsx"):
        for child in node.children:
            if child.type == "variable_declarator":
                for sub in child.children:
                    if sub.type in ("identifier", "name"):
                        return sub.text.decode()
        return None

    if language in ("c", "cpp"):
        # declaration: type name = ...; or type name;
        # Skip function declarations (have a function_declarator child)
        for child in node.children:
            if child.type == "function_declarator":
                return None
        # Descend declarator wrappers to the identifier. Pre-fix this only
        # handled init_declarator/bare identifier, so array globals
        # (`char g_buf[8]` → array_declarator) and pointer globals
        # (`char *p` → pointer_declarator) were missed and fell to
        # interstitial. Recursion catches the common wrapped forms; exotic
        # shapes (multi-declarator, function-pointer) remain unclassified.
        return _c_declarator_name(node)

    if language == "java":
        for child in node.children:
            if child.type == "variable_declarator":
                for sub in child.children:
                    if sub.type == "identifier":
                        return sub.text.decode()
        return None

    if language == "go":
        for child in node.children:
            if child.type in {"var_spec", "const_spec"}:
                for sub in child.children:
                    if sub.type == "identifier":
                        return sub.text.decode()
        return None

    return None


# Tokens an object-like macro body may consist of and still be inert
# data: a string literal, a char literal, a number, or an identifier
# with an optional constant subscript (`tv[0]`).
_MACRO_INERT_TOKEN_RE = re.compile(
    r'\s*('
    r'"(?:\\.|[^"\\])*"'                                   # string literal
    r"|'(?:\\.|[^'\\])+'"                                  # char literal
    r'|[+-]?(?:0[xX][0-9A-Fa-f]+|\d+(?:\.\d+)?)[uUlLfF]*'  # number
    r'|[A-Za-z_]\w*(?:\[\d+\])?'                           # ident / ident[0]
    r')',
    re.ASCII,
)
# Comment gap bounded — a hostile macro line planting `/*` openers
# would otherwise re-scan the line tail per opener (quadratic); real
# one-line comments sit far inside 500 chars.
_MACRO_COMMENT_RE = re.compile(r'/\*.{0,500}?\*/|//.*$')


def _object_macro_body_is_inert(body: str) -> bool:
    """True when an object-like macro body is a single literal /
    identifier (optionally parenthesised) or the string-paste idiom
    (``SSHDIR "/ssh_config"``). Anything with operators, calls, or
    statements — and the empty body (config flags / include guards
    change compilation) — stays a reviewable ``macro``."""
    body = _MACRO_COMMENT_RE.sub(" ", body).strip()
    if body.startswith("(") and body.endswith(")"):
        inner = body[1:-1].strip()
        if "(" not in inner and ")" not in inner:
            body = inner
    if not body:
        return False
    tokens = []
    pos = 0
    while pos < len(body):
        m = _MACRO_INERT_TOKEN_RE.match(body, pos)
        if not m:
            return False
        tokens.append(m.group(1))
        pos = m.end()
    if len(tokens) == 1:
        return True
    # Multiple tokens: only the string-paste idiom is inert — every
    # token an identifier or string literal, at least one string.
    return (
        any(t.startswith('"') for t in tokens)
        and all(t.startswith('"') or t[0].isalpha() or t[0] == "_"
                for t in tokens)
    )


def _extract_macros_regex(content: str) -> list[CodeItem]:
    """Extract C/C++ #define macros via regex.

    Captures all #define directives including include guards. Include guards
    are legitimate code items — they're part of the file's structure.

    Object-like macros (no parameter list) whose single-line body is a
    lone literal / identifier are classified ``constant_macro`` — inert
    named constants that carry no reviewable logic. Function-like
    macros always stay ``macro``: an unsafe function-like macro
    replicates its bug at every expansion site.
    """
    macros = []
    # `re.ASCII` so `\w` matches only ASCII word chars. C identifiers
    # are ASCII per the spec; without the flag, Python's `\w` admits
    # Unicode word characters (Cyrillic, Greek, etc.). A hostile or
    # confused source dropping a non-ASCII identifier through a
    # `#define` would have its name captured here and surfaced into
    # the inventory under a homoglyph that matches a real ASCII
    # identifier — confusing greps + downstream cross-references.
    _DEFINE_RE = re.compile(r'^\s*#\s*define\s+(\w+)(.*)$', re.ASCII)
    lines = split_lines(content)  # \n model, matching the extractors' line coordinates
    for i, line in enumerate(lines, 1):
        m = _DEFINE_RE.match(line)
        if m:
            # Multi-line macros continue while lines end with a
            # backslash. With line_end pinned to the #define line the
            # body lines were covered by NO item — they fell to
            # interstitial and out of every reviewer's sight. Strict
            # `<` clamps a continuation backslash on the file's last
            # line, which otherwise mints a line_end one past EOF.
            end = i
            while end < len(lines) and lines[end - 1].rstrip().endswith("\\"):
                end += 1
            rest = m.group(2)
            # Function-like macros have `(` IMMEDIATELY after the name
            # (a space before `(` makes the parens part of the body).
            kind = KIND_MACRO
            if (
                end == i                      # single-line only
                and not rest.startswith("(")  # object-like
                and _object_macro_body_is_inert(rest)
            ):
                kind = KIND_CONSTANT_MACRO
            macros.append(CodeItem(
                name=m.group(1),
                kind=kind,
                line_start=i,
                line_end=end,
            ))
    return macros


# ---------------------------------------------------------------------------
# SLOC counting
# ---------------------------------------------------------------------------

def count_sloc(content: str, language: str, _tree=None) -> int:
    """Count source lines of code (non-blank, non-comment).

    Uses tree-sitter to identify comments when available,
    falls back to regex-based comment detection.

    Args:
        content: Source text whose lines are counted.
        language: Language name used to pick the tree-sitter parser
            and the comment syntax for the regex fallback.
        _tree: Optional pre-parsed tree-sitter tree (from extract_items).
    """
    lines = split_lines(content)  # \n model, matching the extractors' line coordinates
    total = len(lines)
    blank = sum(1 for line in lines if not line.strip())

    # Use cached tree if provided
    if _tree is not None:
        comment_lines = _count_comment_lines_ts(_tree.root_node)
        return max(0, total - blank - comment_lines)

    if _TS_AVAILABLE:
        try:
            parser = _ts_parser_for(language)
            if parser is not None:
                tree = parser.parse(content.encode())
                comment_lines = _count_comment_lines_ts(tree.root_node)
                return max(0, total - blank - comment_lines)
        except Exception:
            logger.debug("tree-sitter SLOC count failed, falling back to regex", exc_info=True)

    # Regex fallback
    comment_lines = _count_comment_lines_regex(content, language)
    return max(0, total - blank - comment_lines)


def _count_comment_lines_ts(node) -> int:
    """Count lines occupied by comment nodes in a tree-sitter tree."""
    comment_lines: set[int] = set()
    _collect_comment_lines(node, comment_lines)
    return len(comment_lines)


def _collect_comment_lines(node, comment_lines: set, code_lines: set | None = None) -> None:
    """Collect line numbers that are comment-only.

    A line counts as comment-only if it contains a comment but no code.
    Lines like `int x = 1; // init` are code lines, not comment lines.

    Iterative (explicit stack), not recursive: deeply nested ASTs —
    e.g. openssl's ssl/s3_lib.c, whose giant static ciphersuite table
    parses ~1000 levels deep — blow Python's recursion limit and got
    the whole file silently dropped from the inventory.
    """
    if code_lines is None:
        code_lines = set()
        # First pass: collect all lines that have non-comment nodes
        _collect_code_lines(node, code_lines)

    stack = [node]
    while stack:
        n = stack.pop()
        if n.type in ("comment", "line_comment", "block_comment", "multiline_comment"):
            for line in range(n.start_point[0], n.end_point[0] + 1):
                if line not in code_lines:
                    comment_lines.add(line)
        stack.extend(n.children)


def _collect_code_lines(node, code_lines: set) -> None:
    """Collect line numbers that have non-comment, non-whitespace nodes.

    Iterative for the same deep-AST reason as _collect_comment_lines.
    """
    stack = [node]
    while stack:
        n = stack.pop()
        if (n.type not in ("comment", "line_comment", "block_comment", "multiline_comment")
                and not n.children
                # Leaf node that isn't a comment — it's code
                and n.text and n.text.strip()):
            for line in range(n.start_point[0], n.end_point[0] + 1):
                code_lines.add(line)
        stack.extend(n.children)


# Languages counted with hash (#) line comments.
_HASH_COMMENT_LANGS = frozenset(
    {"python", "perl", "shell", "yaml", "ruby"})
# Languages sharing the C comment family (// and /* */). Every
# language the inventory maps that uses it must be listed — a missing
# entry made all its comment lines count as code (SLOC inflation on
# the regex fallback). PHP is listed here AND takes `#` below.
_SLASH_COMMENT_LANGS = frozenset({
    "c", "cpp", "objc", "java", "javascript", "typescript", "tsx",
    "go", "rust", "scala", "kotlin", "swift", "csharp", "php",
})


def _count_comment_lines_regex(content: str, language: str) -> int:
    """Count comment lines using regex. Best-effort fallback.

    Limitations: does not detect Python triple-quoted docstrings as
    non-code. Tree-sitter handles this correctly — use it when available.
    """
    count = 0
    in_block = False
    for line in split_lines(content):
        stripped = line.strip()
        if not stripped:
            continue
        if language in _HASH_COMMENT_LANGS:
            if stripped.startswith("#"):
                count += 1
        elif language == "lua":
            # Long-comment interiors aren't tracked here; `--` lines
            # (incl. `--[[` openers) still count. Best-effort.
            if stripped.startswith("--"):
                count += 1
        elif language == "asm":
            # Comment leader varies per arch/dialect: `;` (NASM, many
            # GAS targets), `#` (GAS on x86), `//` (via cpp).
            if stripped.startswith((";", "#", "//")):
                count += 1
        elif language in _SLASH_COMMENT_LANGS:
            if language == "php" and stripped.startswith("#"):
                count += 1
                continue
            # State-machine comment-walk per line so the in_block
            # state tracks every `/*` open and `*/` close on the
            # line, including the `*/ /* still open` shape where a
            # line closes a block and immediately opens a new one.
            # Pre-fix the simple `if "*/" in stripped` close-check
            # missed the re-open: in_block became False at line end,
            # then every subsequent code line (which was actually
            # inside the new block) was mis-counted as code until
            # the eventual real `*/` arrived. Wallclock-cheap: each
            # line scan is O(line_length).
            entered_in_block = in_block
            i = 0
            while i < len(stripped):
                if in_block:
                    j = stripped.find("*/", i)
                    if j < 0:
                        break
                    in_block = False
                    i = j + 2
                else:
                    j = stripped.find("/*", i)
                    if j < 0:
                        break
                    in_block = True
                    i = j + 2
            # Count the line iff it starts inside a block, starts
            # with `//`, or starts with `/*`.
            if (entered_in_block or stripped.startswith(("//", "/*"))):
                count += 1
    return count
