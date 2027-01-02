"""Executor dispatch and per-language execution logic.

Uses a dispatch table instead of if-chains. Each language registers
an executor function; execute_witness() looks it up and calls it.
"""

from __future__ import annotations

import ast
import contextlib
import contextvars
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import BinaryIO

from core.paths import confine
from core.run.scratch import scratch_dir
from core.run.workdir import exec_workdir

from ._resolve import binding_error
from ._harness import (
    _CALL_MARKER_PREFIX,
    generate_c_harness,
    generate_go_harness,
    generate_java_harness,
    generate_js_harness,
    generate_lua_harness,
    generate_perl_harness,
    generate_php_harness,
    generate_ruby_harness,
    generate_rust_harness,
    generate_ts_harness,
    generate_witness_script,
    validate_import_path,
)
from ._types import (
    _SUPPORTED_LANGS,
    DarkVerifyResult,
    DarkWitnessSpec,
    language_for_file,
)
from core.security.log_sanitisation import escape_nonprintable as _esc
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from core.sandbox._pathpin import PythonRuntimeAlias
    from collections.abc import Callable, Mapping, Sequence

logger = logging.getLogger(__name__)

_WITNESS_TIMEOUT_S = 10
_COMPILE_TIMEOUT_S = 30
_MAX_OUTPUT_BYTES = 8192

# Persistent destination for sandbox --audit evidence, set by
# execute_witness() around executor dispatch. Every witness step
# (compile AND run) routes stdout/stderr capture through a throwaway
# scratch dir passed as the sandbox's ``output=`` — under the CLI
# ``--audit`` flag that scratch dir satisfies the audit-target
# requirement, so the tracer writes its evidence into
# ``<scratch>/.audit/`` and the sweep destroys it with the scratch.
# Threading the run's persistent output dir as ``audit_run_dir=``
# (audit-signal routing only, no Landlock impact) keeps the operator's
# audit trail. A contextvar rather than a parameter on every executor:
# the executor dispatch table has a fixed uniform signature, and the
# value is pure ambient plumbing the executors never read.
_AUDIT_RUN_DIR: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "dark_verify_audit_run_dir", default=None,
)


_DEADLINE: contextvars.ContextVar[float | None] = contextvars.ContextVar(
    "dark_verify_deadline", default=None,
)


class _DeadlineExpired(BaseException):
    """Bypass executor error fallbacks without converting expiry to tool absence."""


def _stage_timeout(ceiling: float) -> float:
    deadline = _DEADLINE.get()
    if deadline is None:
        return ceiling
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _DeadlineExpired
    return min(ceiling, remaining)


_IDENTIFIER_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*\Z")
# Ruby method names may end in one `!` or `?` (`save!`, `valid?`) —
# the plain identifier grammar refused every such finding outright.
# The suffix is pasted into a ruby `.send(:name)`-style call site
# only; it grants no new syntax beyond the method-name grammar.
_RUBY_METHOD_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*[!?]?\Z")
_QUALIFIED_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_.:/]*\Z")

_DANGEROUS_INTERP_FUNCS = frozenset({
    "system", "exec", "eval", "open", "spawn",
    "popen", "fork", "kill", "unlink", "remove", "rmdir",
    "rename", "chmod", "chown", "chdir",
    "require", "load", "import",
    "__import__", "compile", "globals", "locals",
    "getattr", "setattr", "delattr",
    "passthru", "shell_exec", "proc_open", "pcntl_exec",
    "backtick", "send", "__send__",
})

_TYPE_RE = re.compile(
    r"^[a-zA-Z_][a-zA-Z0-9_*&\[\]<>, .:]*\Z"
)

# require_path is pasted into JS/TS require(), Ruby require, PHP
# require_once and Lua require — a load path rooted at the target tree.
# Keep it to plain path characters: anything outside this set (quotes,
# backslashes, $, #, backticks, whitespace) has no business in a module
# path and only shows up in injection attempts.
_REQUIRE_PATH_RE = re.compile(r"^[a-zA-Z0-9_@./-]+\Z")


def _module_ref_error(
    field: str,
    value: str,
    target_root: Path | None,
) -> str | None:
    """Traversal/containment check for spec fields that become load paths.

    require_path (JS/TS/Ruby/PHP/Lua), use_path (Rust), use_module
    (Perl) and import_path (Go) all feed module resolution rooted at
    the target tree; an absolute value or a ``..`` walks the load
    outside it. The fields are separator-joined names, so a plain
    ``..`` substring test covers every separator convention (``/``,
    ``.``, ``::``) at once — legitimate module references never contain
    consecutive dots. With a *target_root* the joined path must also
    resolve inside the root (:func:`core.paths.confine`), which catches
    a repo-planted symlink pointing out of the tree.
    """
    if value.startswith(("/", "\\")):
        return f"{field} must be relative: {value!r}"
    if ".." in value:
        return f"{field} must not contain '..': {value!r}"
    if target_root is not None and confine(target_root, value) is None:
        return f"{field} escapes target root: {value!r}"
    return None

# arg_expressions are target-language literal expressions that the harness
# generators paste verbatim into compiled/interpreted source (C: "NULL",
# "buf", "256"; Go: "nil"; Rust: "0usize", '"x".to_string()'; Java: "null",
# '"admin"').  A substring blocklist over them is trivially bypassed by
# string concatenation ('__import__("o"+"s")'), so validation is an
# ALLOWLIST: each expression must parse (as Python, mode="eval") into the
# small literal grammar in _ALLOWED_EXPR_NODES — constants, bare
# identifiers, dotted names, literal containers, +/-/* arithmetic over
# those, and the one call shape the LLM corpus actually produces
# (zero-argument method on a string/bytes literal, Rust's
# '"x".to_string()').  Typed numeric literals Python cannot parse
# ("0usize", "100L", "1.5f") are matched by _SUFFIXED_NUMBER_RE instead.
# Everything else — general calls, subscripts, lambdas, f-strings,
# statement separators (fail the parse), comments, newlines — is a
# validation error.
_SUFFIXED_NUMBER_RE = re.compile(r"^-?\d+(?:\.\d+)?[a-zA-Z_][a-zA-Z0-9_]*\Z")

# Return-value comparison is exact EXCEPT for cross-language boolean/nil
# spellings (Python "True" vs Go/Ruby "true", "None" vs "nil"/"null"),
# where only the casing differs by language convention. A blanket
# case-insensitive compare would flip refuted to confirmed for any
# case-differing string pair ("admin" vs "ADMIN").
_BOOLEAN_SPELLINGS = frozenset({"true", "false", "nil", "none", "null"})

_ALLOWED_EXPR_NODES = (
    ast.Expression, ast.Constant,
    ast.Tuple, ast.List, ast.Dict, ast.Set,
    ast.Name, ast.Load,
    ast.UnaryOp, ast.USub, ast.UAdd,
    ast.BinOp, ast.Add, ast.Sub, ast.Mult,
    ast.Attribute, ast.Call,
)


def _arg_expression_error(expr_s: str) -> str | None:
    """Allowlist check for a single arg_expression.

    Returns a short reason string when the expression falls outside the
    literal grammar, None when it is acceptable.
    """
    if "\n" in expr_s or "\r" in expr_s:
        return "newline"
    if "#" in expr_s:
        # A trailing Python comment would let arbitrary text past the
        # parser while still being pasted verbatim into the harness.
        return "comment character"
    # Rust borrows: a leading `&` / `&mut` is an inert prefix token (no
    # call or statement-separator power) over an otherwise-allowed
    # literal — strip it so witness args like `&[1, 2]` validate.
    if expr_s.startswith("&"):
        expr_s = expr_s[1:].lstrip()
        if expr_s.startswith("mut "):
            expr_s = expr_s[4:].lstrip()
    if _SUFFIXED_NUMBER_RE.match(expr_s):
        return None  # target-language typed numeric literal (0usize, 100L)
    try:
        tree = ast.parse(expr_s, mode="eval")
    except (SyntaxError, ValueError):
        return "not a parseable literal expression"
    for node in ast.walk(tree):
        if not isinstance(node, _ALLOWED_EXPR_NODES):
            return f"disallowed construct: {type(node).__name__}"
        if isinstance(node, ast.Attribute) and node.attr.startswith("__"):
            return "dunder attribute access"
        if isinstance(node, ast.Call):
            # Only call shape allowed: zero-argument method on a
            # string/bytes literal ('"x".to_string()').  General calls
            # stay rejected — Runtime.getRuntime().exec(...), getattr,
            # __import__ over concatenated strings, etc.
            func = node.func
            if (
                not isinstance(func, ast.Attribute)
                or not isinstance(func.value, ast.Constant)
                or node.args or node.keywords
            ):
                return "function call not allowed"
    return None


# ---------------------------------------------------------------------------
# setup_lines: declaration-only grammar (C/C++/Rust)
# ---------------------------------------------------------------------------
#
# setup_lines are pasted verbatim into the compiled harness main().
# The prompt contract says "variable declaration lines ... NO function
# calls, NO control flow" — but validation used to be a substring
# blocklist, which this file's own arg_expressions doctrine (above)
# concedes is trivially bypassed. The LLM controls both the prediction
# (expected_crash / expected_sanitizer / expected_return) and, through
# free-form setup code, the observation: `raise(SIGSEGV)`, a null
# write, a forged ASan stderr line, or a printf of the harness's JSON
# shape each minted verdict="confirmed" against provably benign
# targets. So setup_lines get the same ALLOWLIST treatment as
# arg_expressions: each line must parse as a single variable
# declaration with a literal initializer. Everything else — calls,
# casts, derefs, control flow, preprocessor, multiple statements — is
# a validation error (fail closed: the witness is dropped, never run).

# Opener pinned to an UNESCAPED delimiter ((?<!\\)): an unterminated
# literal whose interior repeats escaped delimiters (`"` + `\"`*n)
# otherwise makes every embedded delimiter a fresh match attempt that
# re-scans to the end of the line — quadratic on a hostile setup line
# (measured exp 2.00; pinned, exp 1.0). On a well-formed token stream
# no string opens at an escaped delimiter, so the masking is
# unchanged; dropping the pin re-opens the quadratic.
_C_STRING_LIT_RE = re.compile(r'(?<!\\)"(?:\\.|[^"\\])*"')
_C_CHAR_LIT_RE = re.compile(r"'(?:\\.|[^'\\])'")

# declarator: one-or-more type words, optional pointer stars, the
# variable name, optional array dims. No parens (kills function
# declarators, casts and __attribute__), no commas (one variable per
# line keeps the grammar honest). The dims group spells "optional
# digits" as `(?:[0-9]+\s*)?` rather than `[0-9]*` so the two
# whitespace runs around the digits can never both claim the same
# spaces — with `[0-9]*` allowed to match empty, `\s*[0-9]*\s*` has
# quadratically many partitions of one whitespace run and an
# unclosed `[` made the validator a backtracking sink on
# LLM-authored input.
_C_DECL_LHS_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*"            # first type word
    r"(?:\s+[A-Za-z_][A-Za-z0-9_]*)*"     # further type words / name
    r"(?:\s*\*+\s*[A-Za-z_][A-Za-z0-9_]*)?"  # pointer declarator + name
    r"(?:\s*\[\s*(?:[0-9]+\s*)?\])*"      # array dims
    r"\s*$"
)

# initializer after string/char literals were replaced by the inert
# token `_S_`: numbers (incl. hex/suffixed), identifiers (NULL, other
# setup vars), brace init-lists, commas, unary +/-, address-of.
_C_INIT_RHS_RE = re.compile(r"^[A-Za-z0-9_+\-&,.{}\s]*\Z")


def _c_setup_line_error(line: str) -> str | None:
    """Declaration-only allowlist for one C/C++ setup line."""
    stripped = line.strip()
    if not stripped:
        return None
    # Neutralise string/char literal CONTENT first so data bytes can't
    # trip (or dodge) the structural checks below.
    neutral = _C_STRING_LIT_RE.sub("_S_", stripped)
    neutral = _C_CHAR_LIT_RE.sub("_S_", neutral)
    if '"' in neutral or "'" in neutral:
        return "unbalanced string/char literal"
    if not neutral.endswith(";") or neutral.count(";") != 1:
        return "must be a single declaration ending in ';'"
    body = neutral[:-1].strip()
    for ch, what in (("(", "function call / cast"), (")", "function call / cast"),
                     ("#", "preprocessor"), ("/", "comment or division"),
                     ("\\", "line continuation"), ("?", "conditional"),
                     ("%", "operator"), ("!", "operator"), ("^", "operator"),
                     ("|", "operator"), ("~", "operator"), ("<", "operator"),
                     (">", "operator")):
        if ch in body:
            return f"disallowed construct ({what}): {ch!r}"
    lhs, eq, rhs = body.partition("=")
    if eq and ("=" in rhs):
        return "multiple assignment"
    if not _C_DECL_LHS_RE.match(lhs.strip()):
        return "not a variable declaration"
    if eq and not _C_INIT_RHS_RE.match(rhs.strip()):
        return "initializer outside the literal grammar"
    if "*" in rhs:
        return "initializer outside the literal grammar"
    return None


# The type annotation is spelled as non-space chunks separated by
# `\s+` instead of one class with `\s` inside: a class that can eat
# whitespace next to the `\s*=` that follows gives the engine
# quadratically many ways to split the run before `=`, and an
# annotation with no `=` after it made the validator a backtracking
# sink on LLM-authored input. Chunking keeps the accepted language
# identical (any interleaving of type chars and whitespace) while
# every space belongs to exactly one quantifier.
_RUST_LET_RE = re.compile(
    r"^let\s+(?:mut\s+)?[A-Za-z_][A-Za-z0-9_]*"
    r"(?:\s*:\s*[A-Za-z_][A-Za-z0-9_:<>\[\]&',]*"
    r"(?:\s+[A-Za-z0-9_:<>\[\]&',]+)*)?"
    r"\s*=\s*(?P<rhs>.+)$"
)

# Rust initializer character set (after string/char literals are
# masked): identifier paths (`::`, `.`), calls, refs, containers,
# numeric literals. Notably ABSENT: `{`/`}` (blocks, closures with
# captures, struct-init escape), `|` (closures), `=` `<` `>` (no
# turbofish, no comparisons), `*` `/` `%` (no arithmetic-deref
# smuggling), `#` (attributes), `?` (early return), `\\`.
_RUST_EXPR_CHARSET_RE = re.compile(r"^[A-Za-z0-9_:.,&!;()\[\]\s+-]*\Z")

# \b pins the macro name to a word start: unanchored, every position
# inside a long identifier is a fresh scan of the rest of the word —
# quadratic. A mid-word start is a false token either way.
_RUST_MACRO_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*!")

# Prompt contract for Rust setup_lines: "NO unsafe blocks, NO
# std::process". `unsafe` has no legitimate spelling in a literal /
# constructor initializer; `process` covers std::process spellings.
_RUST_FORBIDDEN_TOKENS = ("unsafe", "process")

# The one call shape a Rust setup initializer may keep: zero-argument
# method segments on a (byte-)string literal — the same concession the
# shared arg_expression grammar makes ('"x".to_string()').  After
# masking, a string literal reads `_S_` and a byte-string `b_S_`.  A
# literal receiver is capability-free: no path to fs / io / env, so it
# cannot reach the harness source or the process image.
_RUST_LITERAL_METHOD_RE = re.compile(
    r"^&?\s*b?_S_(?:\.[A-Za-z_][A-Za-z0-9_]*\(\))+\Z"
)


def _rust_expr_error(expr: str) -> str | None:
    """Allowlist for one Rust initializer EXPRESSION.

    NO general function / constructor / method calls — the same
    doctrine as the C declaration-only grammar.  An earlier revision
    allowed plain calls on the argument that setup lines run BEFORE
    the pre-call sentinel, so a crash there could never confirm.  That
    argument was unsound: the run sandbox grants the witness read on
    its own work directory (it must, to exec the binary), where
    harness.rs — and the binary image itself — carry the run's secret
    sentinel token.  A call-capable setup expression can read the
    token, replay the sentinel line plus a forged sanitizer report to
    stderr, then panic — minting verdict="confirmed" against a benign
    target.  No out-of-band token delivery survives arbitrary
    pre-sentinel call power (the token must eventually reach the
    process image), so the call surface itself is what gets removed.
    Illegitimate-but-real constructor initializers now fail validation
    → the witness is dropped (verdict="error"), never run: the failure
    direction is inconclusive, not forged confirmation.

    Still allowed: literals, identifier paths, references, arrays,
    ``vec![…]``, and zero-argument methods on string/byte literals
    (capability-free receivers, mirroring arg_expressions).
    """
    masked = _C_STRING_LIT_RE.sub("_S_", expr.strip())
    masked = _C_CHAR_LIT_RE.sub("_S_", masked)
    if not masked:
        return "empty initializer"
    if '"' in masked:
        return "unbalanced string literal"
    # Residual single quotes (unbalanced char literal, lifetimes) are
    # caught by the charset check below — `'` is not in the set.
    for tok in _RUST_FORBIDDEN_TOKENS:
        if tok in masked:
            return f"disallowed construct: {tok}"
    if not _RUST_EXPR_CHARSET_RE.match(masked):
        return "disallowed character"
    for m in _RUST_MACRO_RE.finditer(masked):
        if m.group(1) != "vec":
            return f"macro not allowed: {m.group(1)}!"
    if ("(" in masked or ")" in masked) and not \
            _RUST_LITERAL_METHOD_RE.match(masked):
        return "function call not allowed"
    # Bracket balance + `;` and `,` only inside brackets (array
    # `[elem; count]`, argument lists). A top-level `;` is a second
    # statement.
    depth = 0
    for ch in masked:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
            if depth < 0:
                return "unbalanced brackets"
        elif ch == ";" and depth == 0:
            return "multiple statements"
    if depth != 0:
        return "unbalanced brackets"
    return None


def _rust_setup_line_error(line: str) -> str | None:
    """let-binding-only allowlist for one Rust setup line."""
    stripped = line.strip()
    if not stripped:
        return None
    if not stripped.endswith(";"):
        return "must be a single let-binding ending in ';'"
    body = stripped[:-1].strip()
    m = _RUST_LET_RE.match(body)
    if not m:
        return "not a let-binding declaration"
    return _rust_expr_error(m.group("rhs"))


_SETUP_VALIDATORS = {
    "c": _c_setup_line_error,
    "cpp": _c_setup_line_error,
    "rust": _rust_setup_line_error,
}


# Java imports are pasted (semicolon-stripped) into `import <x>;` at
# the top of the harness — an embedded newline used to survive the
# strip and open a top-level injection point. Allowlist: a dotted
# identifier path with an optional `static` prefix and `.*` suffix.
_JAVA_IMPORT_RE = re.compile(
    r"^(?:static\s+)?[A-Za-z_$][A-Za-z0-9_$]*"
    r"(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*(?:\.\*)?\Z"
)


def validate_spec(
    spec: DarkWitnessSpec,
    target_root: Path | None = None,
) -> str | None:
    """Pre-execution validation of LLM-generated spec fields.

    Returns an error string if the spec contains dangerous patterns,
    None if it passes validation. Defense-in-depth layer — the sandbox
    is the primary defense, this catches obvious injection attempts
    before code generation. When *target_root* is given, the load-path
    fields must also resolve inside it.
    """
    # Derive the language the same way execute_witness dispatches — a
    # spec with language unset must not skip the interpreter check.
    lang = spec.language or language_for_file(spec.file) or ""
    name_re = _RUBY_METHOD_RE if lang == "ruby" else _IDENTIFIER_RE
    if not name_re.match(spec.function):
        return f"invalid function name: {spec.function!r}"
    if lang in ("python", "ruby", "php", "perl", "javascript", "typescript",
                "lua") and spec.function.lower() in _DANGEROUS_INTERP_FUNCS:
        return f"dangerous builtin as function name: {spec.function!r}"

    lc = spec.lang_config
    for expr in lc.get("arg_expressions", []):
        expr_s = str(expr)
        reason = _arg_expression_error(expr_s)
        if reason:
            return (
                f"code injection risk in arg_expression "
                f"({reason}): {expr_s[:60]!r}"
            )

    # Compiled-language harness generators fall back to raw spec.args
    # when arg_expressions is absent — those values are then pasted as
    # target-language EXPRESSIONS, so they get the same allowlist at
    # the use-site (interpreted languages render args as quoted DATA
    # and are exempt).
    if lang in ("c", "cpp", "rust", "go", "java") and (
            "arg_expressions" not in lc):
        for arg in spec.args:
            arg_s = str(arg)
            reason = _arg_expression_error(arg_s)
            if reason:
                return (
                    f"code injection risk in args used as expression "
                    f"({reason}): {arg_s[:60]!r}"
                )

    rt = lc.get("return_type", "")
    if rt and not _TYPE_RE.match(rt):
        return f"invalid return_type: {rt!r}"

    # param_types are pasted verbatim into the C extern declaration —
    # unvalidated, `int); __attribute__((constructor)) ...` compiled
    # and crashed before main. Each element must be a plain type
    # spelling (same grammar as return_type).
    for pt in lc.get("param_types", []):
        pt_s = str(pt)
        if not _TYPE_RE.match(pt_s):
            return f"invalid param_type: {pt_s[:60]!r}"

    # setup_lines (C/C++/Rust): declaration-only grammar. Checked here
    # (the shared pre-execution chokepoint) as well as in the native
    # executors so no dispatch path can skip it.
    if lang in _SETUP_VALIDATORS:
        setup_err = _validate_setup(lc.get("setup_lines", []), lang)
        if setup_err:
            return setup_err

    if lang == "go":
        # import_alias is pasted raw into the harness import block and
        # the call prefix — a multiline alias is full Go code
        # injection (an injected func init() could replay the sentinel
        # and forge the token-bearing verdict epilogue, the channel
        # the setup-lines grammar closed for the native lanes). The
        # only production producer pins "target", but this validator
        # is the shared pre-execution chokepoint whose contract is
        # that EVERY code-bearing field passes a typed grammar.
        alias = str(lc.get("import_alias", ""))
        if alias and not _IDENTIFIER_RE.match(alias):
            return f"invalid import_alias: {alias[:60]!r}"

    cn = lc.get("class_name", "")
    if cn and not _QUALIFIED_RE.match(cn):
        return f"invalid class_name: {cn!r}"

    if lang == "java":
        # javac translates backslash-uXXXX escapes EVERYWHERE in
        # phase 1 (JLS 3.3), before tokenization — a string Constant
        # carrying the escape for a double quote passes the
        # Python-literal allowlist yet becomes a closing quote in the
        # pasted harness (and the linefeed escape smuggles a newline
        # past the newline check), letting an LLM-authored arg inject
        # statements that print the verdict JSON and mint "confirmed"
        # against a benign target. Any backslash-u shape is rejected
        # for the Java harness (JLS allows repeated u markers, so the
        # two-character prefix is the decisive shape); the lost exotic
        # legit arg degrades to no-witness, never to a wrong verdict.
        for expr in (
            lc.get("arg_expressions") or [str(a) for a in spec.args]
        ):
            if "\\u" in str(expr):
                return (
                    "code injection risk in arg_expression (java "
                    f"unicode escape): {str(expr)[:60]!r}"
                )
        # imports are pasted into `import <x>;` lines — allowlist to a
        # dotted identifier path (an embedded newline used to survive
        # the generator's ';' strip and inject top-level Java code).
        # Binding the imports and class_name to the finding's file is
        # the resolution engine's job (binding_error below).
        for imp in lc.get("imports", []):
            imp_s = str(imp).strip()
            if imp_s and not _JAVA_IMPORT_RE.match(imp_s):
                return f"invalid java import: {imp_s[:60]!r}"

    up = lc.get("use_path", "")
    if up:
        if not _QUALIFIED_RE.match(up):
            return f"invalid use_path: {up!r}"
        err = _module_ref_error("use_path", up, target_root)
        if err:
            return err

    um = lc.get("use_module", "")
    if um:
        if not _QUALIFIED_RE.match(um):
            return f"invalid use_module: {um!r}"
        err = _module_ref_error("use_module", um, target_root)
        if err:
            return err

    ip = lc.get("import_path", "")
    if ip:
        if not re.match(r"^[a-zA-Z0-9_./-]+\Z", ip):
            return f"invalid import_path: {ip!r}"
        err = _module_ref_error("import_path", ip, target_root)
        if err:
            return err

    rp = lc.get("require_path", "")
    if rp:
        if not _REQUIRE_PATH_RE.match(rp):
            return f"invalid require_path: {rp!r}"
        err = _module_ref_error("require_path", rp, target_root)
        if err:
            return err

    # Module binding holds in the RESOLUTION direction for every lane:
    # the reference the harness will hand the loader must resolve to
    # the finding's file under the loader's real rules, or the spec is
    # refused (see core/audit/dark_verify/_resolve.py).
    return binding_error(spec, lang, target_root)


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


_ORIGINAL_DIFFERENTIAL_RETURN = contextvars.ContextVar("original_differential_witness_return", default=None)
_ORIGINAL_DIFFERENTIAL_BINDING = None


def _bind_original_differential_return(module):
    global _ORIGINAL_DIFFERENTIAL_BINDING
    import sys
    from types import ModuleType, FunctionType
    if type(module) is not ModuleType:
        raise ValueError('differential_original_return_epoch')
    namespace = ModuleType.__getattribute__(module,'__dict__')
    binder = dict.get(namespace,'bind_original_differential')
    callback = dict.get(namespace,'capture_original_differential_witness_return')
    frame = sys._getframe(1)
    if (_ORIGINAL_DIFFERENTIAL_BINDING is not None or type(binder) is not FunctionType
            or type(callback) is not FunctionType or frame.f_code is not binder.__code__
            or frame.f_globals is not namespace or callback.__globals__ is not namespace
            or callback.__defaults__ is not None or callback.__kwdefaults__ is not None
            or callback.__closure__ is not None):
        raise ValueError('differential_original_return_epoch')
    _ORIGINAL_DIFFERENTIAL_BINDING = (callback,callback.__code__,namespace)


def _original_differential_return(value):
    from types import FunctionType, ModuleType
    if type(_ORIGINAL_DIFFERENTIAL_RETURN) is not contextvars.ContextVar:
        raise ValueError('differential_original_execution_context_changed')
    selected = _ORIGINAL_DIFFERENTIAL_RETURN.get()
    if selected is None:
        return value
    binding = _ORIGINAL_DIFFERENTIAL_BINDING
    # The active callback profile comes from the independent original G
    # enrollment, not a live module tuple that can be jointly rebound with
    # its function alias. This branch is absent on unselected executions.
    from .. import ordinary_primary_publication as publication
    if type(publication) is not ModuleType:
        raise ValueError('differential_original_return_custody_changed')
    namespace = ModuleType.__getattribute__(publication,'__dict__')
    if type(namespace) is not dict or any(type(key) is not str for key in dict.keys(namespace)):
        raise ValueError('differential_original_return_custody_changed')
    custody = dict.get(namespace,'_DIFFERENTIAL_STATE_CUSTODY')
    if type(custody) is not tuple or len(custody) != 8 or type(custody[2]) is not tuple:
        raise ValueError('differential_original_return_custody_changed')
    held = [row[1] for row in custody[2]
            if type(row) is tuple and len(row) == 2 and type(row[0]) is str and row[0] == '_EXECUTOR_STATE']
    if (len(held) != 1 or type(held[0]) is not tuple or len(held[0]) != 10
            or binding is not held[0][9] or _ORIGINAL_DIFFERENTIAL_RETURN is not held[0][4]):
        raise ValueError('differential_original_return_custody_changed')
    if (type(binding) is not tuple or len(binding) != 3
            or type(binding[0]) is not FunctionType or type(binding[2]) is not dict
            or any(type(key) is not str for key in dict.keys(binding[2]))
            or dict.get(binding[2],'capture_original_differential_witness_return') is not binding[0]
            or binding[0].__code__ is not binding[1] or binding[0].__globals__ is not binding[2]
            or binding[0].__defaults__ is not None or binding[0].__kwdefaults__ is not None
            or binding[0].__closure__ is not None):
        raise ValueError('differential_original_return_definition_changed')
    binding[0](selected,value)
    return value


def execute_witness(
    spec: DarkWitnessSpec,
    target_root: Path,
    *,
    timeout_s: int = _WITNESS_TIMEOUT_S,
    audit_run_dir: str | Path | None = None,
    deadline_monotonic: float | None = None,
) -> DarkVerifyResult:
    """Verify with one optional absolute deadline shared by preparation and steps.

    Each dispatched step retains its existing timeout ceiling. The deadline
    does not interrupt Python preparation or shorten sandbox cleanup grace.
    Nested verification cannot extend the enclosing operation's deadline.
    """
    inherited = _DEADLINE.get()
    deadline = deadline_monotonic
    if inherited is not None:
        deadline = inherited if deadline is None else min(deadline, inherited)
    token = _DEADLINE.set(deadline)
    try:
        _stage_timeout(timeout_s)
        return _original_differential_return(_execute_witness(
            spec, target_root, timeout_s=timeout_s, audit_run_dir=audit_run_dir,
        ))
    except _DeadlineExpired:
        return _original_differential_return(DarkVerifyResult(
            finding_key=spec.finding_key,
            verdict="inconclusive",
            language=spec.language or language_for_file(spec.file) or "",
            match_detail="processing timeout: verification deadline expired",
            oracle_reliability="unavailable",
        ))
    finally:
        _DEADLINE.reset(token)


def _execute_witness(
    spec: DarkWitnessSpec,
    target_root: Path,
    *,
    timeout_s: int = _WITNESS_TIMEOUT_S,
    audit_run_dir: str | Path | None = None,
) -> DarkVerifyResult:
    """Execute a witness and compare output to expectations.

    Dispatches to the appropriate language executor based on the spec's
    language field (auto-detected from file extension if not set).

    ``audit_run_dir``: the run's persistent output directory. Under the
    sandbox CLI ``--audit`` flag it becomes the tracer's evidence
    destination for every witness step — without it the evidence lands
    in the step's throwaway scratch dir and is destroyed on sweep.
    Ignored (with a debug note) when the directory does not exist: the
    sandbox raises ValueError for a missing audit_run_dir, and a lost
    audit trail must not cost the witness verdict.
    """
    lang = spec.language or language_for_file(spec.file) or ""
    if lang not in _SUPPORTED_LANGS:
        return DarkVerifyResult(
            finding_key=spec.finding_key,
            verdict="error",
            language=lang,
            match_detail=f"unsupported language: {lang or '(unknown)'}",
        )

    # spec.file is documented as repo-relative; a traversal value
    # ("../../...") would make the host-side source reads below (Go and
    # Rust executors read the file unsandboxed and splice it into the
    # compiled witness) pull in arbitrary operator files.
    source_file = target_root / spec.file
    try:
        contained = source_file.resolve().is_relative_to(
            Path(target_root).resolve())
    except OSError:
        contained = False
    if not contained:
        return DarkVerifyResult(
            finding_key=spec.finding_key,
            verdict="error",
            language=lang,
            match_detail=f"source path escapes target root: {_esc(spec.file)}",
        )
    if not source_file.is_file():
        return DarkVerifyResult(
            finding_key=spec.finding_key,
            verdict="error",
            language=lang,
            match_detail=f"source file not found: {_esc(spec.file)}",
        )

    spec_err = validate_spec(spec, target_root)
    if spec_err:
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language=lang,
            match_detail=f"spec validation failed: {spec_err}",
        )

    executor = _EXECUTORS.get(lang)
    if not executor:
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language=lang,
            match_detail=f"no executor for language: {lang}",
        )
    evidence_dir: str | None = None
    if audit_run_dir:
        # Mirror the sandbox's own audit-target validation (exists AND
        # writable) — either failure raises ValueError there, and a
        # lost audit trail must degrade to the scratch-dir behaviour,
        # never cost the verdict.
        if Path(audit_run_dir).is_dir() and os.access(
            audit_run_dir, os.W_OK | os.X_OK,
        ):
            evidence_dir = str(audit_run_dir)
        else:
            logger.debug(
                "audit_run_dir %s missing or not writable — compile/run "
                "audit evidence for this witness stays in the scratch "
                "dir",
                audit_run_dir,
            )
    token = _AUDIT_RUN_DIR.set(evidence_dir)
    try:
        return executor(spec, target_root, timeout_s)
    finally:
        _AUDIT_RUN_DIR.reset(token)


# ---------------------------------------------------------------------------
# Shared JSON output classifier
# ---------------------------------------------------------------------------


# Languages whose witness prompts define ``expected_exception`` as an
# error-MESSAGE substring rather than an exception class/type token:
# Lua's pcall and Perl's die carry no exception class, so their
# harnesses report a fixed ``type`` token ("error" / "die") that holds
# no signal — comparing the prediction against it would refute every
# correctly-predicted error.
_MESSAGE_MATCH_LANGS = frozenset({"lua", "perl"})


def _pointer_return(spec: DarkWitnessSpec) -> bool:
    """True when a C-family spec declares ANY pointer return.

    The C harness prints every pointer return as %p pointer identity
    (a %s dereference in the HARNESS could itself fault; see
    ``_c_format_for_type``), so the printed value is an address a
    predicted value can never match — for ``char *`` and equally for
    ``const char *`` / ``void *`` / ``int *`` / every other pointer
    spelling. Guarding only the exact ``char*`` spelling turned a
    correct prediction on any other pointer-returning function into a
    wrong authoritative refutation (the common "NULL" prediction vs
    the %p rendering, which is itself platform-dependent).
    """
    rt = str(spec.lang_config.get("return_type", "")).strip()
    return rt.endswith("*")


class _DuplicateKeyError(ValueError):
    """A witness status line carried a duplicate JSON key.

    The harness epilogues emit each key exactly once, so a duplicate
    can only come from injected text riding inside the authenticated
    epilogue (``json.loads`` keeps the LAST duplicate — a smuggled
    ``"status"``/``"value"`` pair would silently override the real
    one). Belt behind the per-lane encoders: any lane that regresses
    to raw interpolation fails here instead of minting a verdict.
    """


def _reject_duplicate_keys(pairs: list) -> dict:
    """``object_pairs_hook`` that refuses duplicate keys."""
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise _DuplicateKeyError(key)
        seen.add(key)
    return dict(pairs)


def _recover_token_line(
    stdout: str, expected_token: str,
) -> dict | None:
    """The LAST stdout line that parses as a JSON object carrying the
    harness token, or None. Scanned from the end (the epilogue prints
    last); a line that repeats a key is skipped as tampered, exactly
    like the whole-stdout path. Lines without the token are target
    chatter — never candidates, whatever they parse as."""
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if not line.startswith("{") or expected_token not in line:
            continue
        try:
            candidate = json.loads(
                line, object_pairs_hook=_reject_duplicate_keys)
        except (_DuplicateKeyError, json.JSONDecodeError):
            continue
        if isinstance(candidate, dict) \
                and candidate.get("token") == expected_token:
            return candidate
    return None


def _classify_json_output(
    spec: DarkWitnessSpec,
    stdout: str,
    language: str,
    *,
    expected_token: str = "",
    sanitizers_active: bool = True,
) -> DarkVerifyResult:
    """Classify JSON-formatted output from any language harness.

    When *expected_token* is set, the JSON must echo it back in its
    ``token`` field. The harness template embeds the token (generated
    in-process AFTER the LLM response was parsed — neither the witness
    LLM nor the scanned repo can know it), so a status line printed by
    anything other than the harness's own epilogue — a forged
    ``{"status":"returned",...}`` from pasted code or from the target
    itself — fails authentication and classifies as inconclusive.
    """
    stdout = stdout.strip()
    if not stdout:
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="inconclusive",
            language=language,
            match_detail="no output from witness",
        )

    try:
        data = json.loads(stdout, object_pairs_hook=_reject_duplicate_keys)
    except _DuplicateKeyError as dup:
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="inconclusive",
            language=language,
            match_detail=(
                f"duplicate JSON key {dup} in witness output — the "
                f"harness epilogue never repeats a key; tampered line "
                f"not accepted"
            ),
        )
    except json.JSONDecodeError:
        # Chatty target: the function under test may print its own
        # text around the harness epilogue's single JSON line, and a
        # whole-stdout parse classified every such run inconclusive.
        # Recover the epilogue line — AUTHENTICATED lane only: the
        # token (minted in-process after the LLM response was parsed)
        # is what distinguishes the harness's line from anything the
        # target printed, so without an expected token there is
        # nothing safe to recover from chatter.
        data = None
        if expected_token:
            data = _recover_token_line(stdout, expected_token)
        if data is None:
            return DarkVerifyResult(
                finding_key=spec.finding_key, verdict="inconclusive",
                language=language,
                match_detail=f"unparseable output: {_esc(stdout[:200])}",
            )

    if expected_token and data.get("token") != expected_token:
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="inconclusive",
            language=language,
            match_detail=(
                "witness output missing the harness token — not emitted "
                "by the harness epilogue; not accepted"
            ),
        )

    # Sanitise string values from the parsed witness JSON: the harness
    # output comes from sandboxed execution and may contain terminal
    # escape sequences (OSC 52 clipboard exfiltration, C1 controls).
    for _k in ("status", "type", "message", "value"):
        _v = data.get(_k)
        if isinstance(_v, str):
            data[_k] = _esc(_v)
    status = data.get("status", "")

    if status == "import_error":
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language=language,
            match_detail=f"import failed: {data.get('message', '')}",
            observed_status="import_error",
        )

    if status == "binding_error":
        # The harness's post-load assertion found the loader bound a
        # DIFFERENT artifact than the finding's file — whatever ran is
        # not the code under test, so no verdict may be minted.
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language=language,
            match_detail=(
                f"module binding failed at load time: "
                f"{data.get('message', '')}"
            ),
            observed_status="binding_error",
        )

    if status == "arg_binding_error":
        # The arguments never bound the target's signature — the call
        # boundary refused the vector before any target code ran, so
        # the failure characterises the witness arguments, not the
        # code under test. No verdict may be minted in EITHER
        # direction: an expected TypeError must not read as confirmed
        # off a mis-shaped vector, and a boundary refusal must never
        # read as the function semantically rejecting the input.
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error",
            language=language,
            match_detail=(
                f"arguments do not bind the target signature: "
                f"{data.get('message', '')}"
            ),
            observed_status="arg_binding_error",
        )

    expected_exc = spec.expected_exception

    if status == "exception":
        exc_type = data.get("type", "")
        exc_msg = data.get("message", "")
        if expected_exc:
            if language in _MESSAGE_MATCH_LANGS:
                if expected_exc in exc_msg:
                    return DarkVerifyResult(
                        finding_key=spec.finding_key, verdict="confirmed",
                        language=language,
                        actual_exception=f"{exc_type}: {exc_msg}",
                        match_detail="error message contains prediction",
                        observed_status="exception",
                    )
                return DarkVerifyResult(
                    finding_key=spec.finding_key, verdict="refuted",
                    language=language,
                    actual_exception=f"{exc_type}: {exc_msg}",
                    match_detail=(
                        f"expected error message containing "
                        f"{expected_exc!r}, got: {exc_msg[:200]}"
                    ),
                    observed_status="exception",
                )
            if exc_type == expected_exc:
                return DarkVerifyResult(
                    finding_key=spec.finding_key, verdict="confirmed",
                    language=language,
                    actual_exception=f"{exc_type}: {exc_msg}",
                    match_detail="exception type matches prediction",
                    observed_status="exception",
                )
            return DarkVerifyResult(
                finding_key=spec.finding_key, verdict="refuted",
                language=language,
                actual_exception=f"{exc_type}: {exc_msg}",
                match_detail=f"expected {expected_exc}, got {exc_type}",
                observed_status="exception",
            )
        # No exception was predicted: an unexpected exception proves
        # the witness (arguments, import path, harness) is wrong about
        # the mechanism, not that the hypothesis is right — a TypeError
        # from a mis-guessed signature must never read as a bug.
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error",
            language=language,
            actual_exception=f"{exc_type}: {exc_msg}",
            match_detail=(
                "unexpected exception — witness stated no exception "
                "expectation; not accepted as confirmation"
            ),
            observed_status="exception",
        )

    if status == "returned":
        actual_repr = data.get("value", "")
        if expected_exc:
            return DarkVerifyResult(
                finding_key=spec.finding_key, verdict="refuted",
                language=language, actual_return=actual_repr,
                match_detail=(
                    f"expected {expected_exc} exception, "
                    f"but function returned normally"
                ),
                observed_status="returned",
            )
        # A return-value match may only confirm when the witness's
        # stated expectation IS a return-value check. A spec that
        # predicted a crash/sanitizer signal and returned normally is
        # refuted regardless of what the value happens to be.
        if spec.expected_crash or spec.expected_sanitizer:
            if not sanitizers_active:
                # The binary ran WITHOUT its sanitizers (the Rust
                # executor's non-instrumented fallback build): a
                # memory-safety bug can complete "normally" there, so
                # the clean run is not a refutation.
                return DarkVerifyResult(
                    finding_key=spec.finding_key, verdict="inconclusive",
                    language=language, actual_return=actual_repr,
                    match_detail=(
                        "expected crash/sanitizer signal and the run "
                        "completed normally — but the fallback build "
                        "carries no sanitizers, so the crash could not "
                        "have been observed; not a refutation"
                    ),
                    observed_status="returned",
                )
            return DarkVerifyResult(
                finding_key=spec.finding_key, verdict="refuted",
                language=language, actual_return=actual_repr,
                match_detail=(
                    "expected crash/sanitizer signal, but function "
                    "returned normally"
                ),
                observed_status="returned",
            )
        if spec.expected_return is not None:
            if language in ("c", "cpp") and _pointer_return(spec):
                return DarkVerifyResult(
                    finding_key=spec.finding_key, verdict="inconclusive",
                    language=language, actual_return=actual_repr,
                    match_detail=(
                        "pointer return is printed as pointer identity "
                        "(see _c_format_for_type), so the predicted "
                        "value cannot be compared; not a refutation"
                    ),
                    observed_status="returned",
                )
            if language == "python":
                # Python harness uses repr(), which includes quotes for strings
                expected_repr = repr(spec.expected_return)
            else:
                expected_repr = str(spec.expected_return)
                # Strip surrounding quotes from actual output for non-Python
                # languages — harnesses may quote the value in JSON
                if (
                    len(actual_repr) >= 2
                    and actual_repr[0] in ('"', "'")
                    and actual_repr[-1] == actual_repr[0]
                ):
                    actual_repr = actual_repr[1:-1]
            folded = actual_repr.lower()
            matches = actual_repr == expected_repr or (
                folded == expected_repr.lower()
                and folded in _BOOLEAN_SPELLINGS
            )
            if matches:
                return DarkVerifyResult(
                    finding_key=spec.finding_key, verdict="confirmed",
                    language=language, actual_return=actual_repr,
                    match_detail="return value matches prediction",
                    observed_status="returned",
                )
            return DarkVerifyResult(
                finding_key=spec.finding_key, verdict="refuted",
                language=language, actual_return=actual_repr,
                match_detail=f"expected {expected_repr}, got {actual_repr}",
                observed_status="returned",
            )
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="inconclusive",
            language=language, actual_return=actual_repr,
            match_detail="no expected value to compare against",
            observed_status="returned",
        )

    return DarkVerifyResult(
        finding_key=spec.finding_key, verdict="inconclusive",
        language=language,
        match_detail=f"unknown status: {status}",
    )


_classify_output = _classify_json_output


# ---------------------------------------------------------------------------
# Shared: sandbox access — FAIL CLOSED when the sandbox is unavailable
# ---------------------------------------------------------------------------

_SANDBOX_REFUSAL = "sandbox unavailable — refusing to execute target-derived code"


def _fresh_procfs_required() -> bool:
    """Same untrusted fresh-procfs contract as run_untrusted()."""
    try:
        from core.sandbox.context import untrusted_fresh_procfs_required
    except ImportError:
        return False
    return untrusted_fresh_procfs_required()


def _import_sandbox_run() -> Callable | None:
    """Import the sandbox entry point, or None when core.sandbox is missing.

    Callers FAIL CLOSED: every witness step executes target-derived code —
    the run steps obviously, but the compile steps too (javac discovers
    annotation processors on the compile classpath; C/Rust compiles honour
    #embed/.incbin/include_str! reads of any operator-readable file and
    embed the bytes into the produced binary).  "No sandbox" therefore
    means "no execution", never a plain subprocess.run fallback.  Mirrors
    _run_autobuild_sandboxed in core/dataflow/cvefix_walk.py.
    """
    try:
        from core.sandbox.context import run as sandbox_run
    except ImportError:
        return None
    return sandbox_run


def _sandbox_refusal_result(
    spec: DarkWitnessSpec, language: str,
) -> DarkVerifyResult:
    """Error verdict for a witness step refused because core.sandbox is absent."""
    return DarkVerifyResult(
        finding_key=spec.finding_key, verdict="error", language=language,
        match_detail=_SANDBOX_REFUSAL,
    )


def floor_refusal_result(
    spec: DarkWitnessSpec, language: str, exc: BaseException,
) -> DarkVerifyResult:
    """Error-shaped verdict for a containment-floor refusal.

    The verification-seam mapping for ``SandboxFloorError``: the
    sandbox refused to execute the witness at the tier the untrusted
    contract requires, so the environment — not the hypothesis — is
    the story. Vocabulary deliberately unchanged (``verdict="error"``,
    no new enum value); the structured payload rides ``match_detail``
    and ``oracle_reliability="unavailable"`` keeps the classifier's
    authority honest. Raises ``TypeError`` when ``exc`` is not a
    floor refusal — callers must only map the typed subtype
    (record-then-raise: they re-raise ``exc`` after recording this).
    """
    from core.witness.sandbox_outcome import refusal_detail

    detail = refusal_detail(exc)
    if detail is None:
        msg = f"not a containment-floor refusal: {type(exc).__name__}"
        raise TypeError(msg)
    remedies = detail["remedies"] or str(exc)
    return DarkVerifyResult(
        finding_key=spec.finding_key, verdict="error", language=language,
        match_detail=(
            f"{detail['status']}: containment floor {detail['floor']} "
            f"required, {detail['achievable']} achievable — "
            f"witness never executed; remedies: {remedies}"
        ),
        oracle_reliability="unavailable",
    )


_SYSTEM_TOOLCHAIN_PREFIXES = ("/usr/", "/lib/", "/lib64/", "/etc/", "/bin/", "/sbin/")


# Parent-side capture bound. The executors used capture_output=True
# and sliced proc.stdout[:_MAX_OUTPUT_BYTES] only AFTER the child
# exited — a hostile witness looping print() for its timeout window
# fed an unbounded pipe accumulation buffer into the auditor process
# (RLIMIT_FSIZE bounds files, not pipes; the child-side memory rlimit
# does not bound the parent's buffer). Streams are redirected to
# tmpfiles and read back capped instead: head-only for stdout
# (matching the existing head-slice truncation semantics), head+tail
# for stderr — PLUS marker-anchored windows (see ``anchors`` below):
# positional head/tail capture alone let attacker-controlled padding
# evict the harness sentinel and the sanitizer report from the window
# classification sees, flipping genuine crashes to inconclusive from
# stderr content alone.
_CAPTURE_CAP_BYTES = 64 * 1024
_TRUNCATION_MARKER = "\n...[output truncated]...\n"

# Marker-anchored retention: the FULL stream is scanned with a
# bounded incremental matcher and a context window around each marker
# hit is retained for classification, in stream order, alongside the
# positional head/tail diagnostics. Bounded memory: the scan carries
# only max(len(marker))-1 bytes between chunks and records at most
# the first/last _ANCHOR_HITS_KEPT hit offsets per marker (a hostile
# stream spamming a marker cannot grow the offset lists — and the
# harness sentinel carries the run's secret token, so it cannot be
# spammed at all).
_ANCHOR_PRE_CONTEXT = 256
_ANCHOR_POST_CONTEXT = 4096
_ANCHOR_HITS_KEPT = 4
_ANCHOR_SCAN_CHUNK = 1 << 20

# Sanitizer-report anchor: every family observe.py classifies spells
# its name "...Sanitizer" (AddressSanitizer, UndefinedBehaviorSanitizer,
# MemorySanitizer, ThreadSanitizer), and the post-sentinel ordering
# check in _classify_native_output greps the same token.
_SANITIZER_ANCHOR = b"Sanitizer"


def _open_untrusted_regular(path: Path) -> BinaryIO | None:
    """Open a child-writable artifact for reading, refusing plants.

    The cap files live in the sandbox's child-writable output
    directory: target-derived code runs there BY DESIGN and can
    unlink the parent-created file and plant a symlink (exfiltrating
    a foreign file into persisted witness stdout) or a FIFO (the
    unsandboxed parent's ``open()`` then blocks forever).  Same
    discipline as ``_read_child_tail_untrusted`` in
    :mod:`core.audit.validate`: O_NOFOLLOW + O_NONBLOCK at open,
    S_ISREG on the OPENED inode (fstat — no stat/open race), refusal
    reads as an unreadable file.  O_NONBLOCK is inert once the inode
    is verified regular.
    """
    import stat as _stat

    from typing import cast

    from core.source.streams import adopt_fd, owned_fd

    try:
        fd = os.open(
            str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
        )
    except OSError:
        return None
    close_pending = True

    def close_unreturned(value):
        if close_pending:
            os.close(value)

    with owned_fd(fd, close_fd=close_unreturned):
        try:
            if not _stat.S_ISREG(os.fstat(fd).st_mode):
                close_pending = False
                os.close(fd)
                return None
            close_pending = False
            return cast(BinaryIO, adopt_fd(fd, "rb", os.close))
        except OSError:
            return None


def _scan_anchor_offsets(
    f: BinaryIO, anchors: tuple[bytes, ...],
) -> list[int]:
    """Offsets of anchor-marker hits across the FULL stream of the
    already-vetted open file *f* (scanned from offset 0).

    Incremental chunked scan (bounded memory); per marker only the
    first and last ``_ANCHOR_HITS_KEPT`` hits are recorded so a stream
    spamming a marker cannot balloon the result.
    """
    from collections import deque

    firsts: dict[bytes, list[int]] = {m: [] for m in anchors}
    lasts: dict[bytes, deque] = {
        m: deque(maxlen=_ANCHOR_HITS_KEPT) for m in anchors
    }
    overlap = max(len(m) for m in anchors) - 1
    carry = b""
    pos = 0  # absolute offset of the next unread byte
    f.seek(0)
    while True:
        block = f.read(_ANCHOR_SCAN_CHUNK)
        if not block:
            break
        buf = carry + block
        base = pos - len(carry)
        for m in anchors:
            start = 0
            while True:
                i = buf.find(m, start)
                if i < 0:
                    break
                # A match ending inside the carry region was fully
                # visible last round — skip the double-count.
                if i + len(m) > len(carry):
                    off = base + i
                    if len(firsts[m]) < _ANCHOR_HITS_KEPT:
                        firsts[m].append(off)
                    lasts[m].append(off)
                start = i + 1
        pos += len(block)
        carry = buf[-overlap:] if overlap > 0 else b""
    offsets: set[int] = set()
    for m in anchors:
        for off in firsts[m]:
            offsets.add(off)
        for off in lasts[m]:
            offsets.add(off)
    return sorted(offsets)


def _read_capped(
    path: Path,
    *,
    keep_tail: bool,
    anchors: tuple[bytes, ...] = (),
) -> tuple[str, bool]:
    """Read a bounded view of *path*: ``(text, truncated)``.

    Retains the head (+ tail when ``keep_tail``) plus, when *anchors*
    are given, a context window around each anchor-marker hit found by
    scanning the FULL stream — all in stream order, gaps replaced by
    ``_TRUNCATION_MARKER``. ``truncated`` is True when any byte of the
    stream was dropped.

    The artifact sits in the child-writable capture directory, so the
    open routes through :func:`_open_untrusted_regular` (symlink and
    FIFO plants read as an unreadable file) and every pass — size,
    anchor scan, interval reads — runs on that one vetted fd.
    """
    from core.source.streams import preserving_stream_error

    f = _open_untrusted_regular(path)
    if f is None:
        return "", False
    with preserving_stream_error(contextlib.closing(f)):
        try:
            size = os.fstat(f.fileno()).st_size
            if size <= 2 * _CAPTURE_CAP_BYTES:
                text = f.read(2 * _CAPTURE_CAP_BYTES).decode(
                    "utf-8", errors="replace",
                )
                return text, False
            intervals: list[tuple[int, int]] = [(0, _CAPTURE_CAP_BYTES)]
            if keep_tail:
                intervals.append((size - _CAPTURE_CAP_BYTES, size))
            if anchors:
                for off in _scan_anchor_offsets(f, anchors):
                    lo = max(0, off - _ANCHOR_PRE_CONTEXT)
                    hi = min(size, off + _ANCHOR_POST_CONTEXT)
                    intervals.append((lo, hi))
            intervals.sort()
            merged: list[list[int]] = []
            for lo, hi in intervals:
                if merged and lo <= merged[-1][1]:
                    merged[-1][1] = max(merged[-1][1], hi)
                else:
                    merged.append([lo, hi])
            pieces: list[str] = []
            covered = 0
            prev_end = 0
            for lo, hi in merged:
                if lo > prev_end:
                    pieces.append(_TRUNCATION_MARKER)
                f.seek(lo)
                pieces.append(
                    f.read(hi - lo).decode("utf-8", errors="replace"),
                )
                covered += hi - lo
                prev_end = hi
            if prev_end < size:
                pieces.append(_TRUNCATION_MARKER)
            return "".join(pieces), covered < size
        except OSError:
            return "", False



def _merge_capped_stderr_classification(proc, label: str) -> None:
    """Re-derive stderr-based sandbox classification on capped text.

    The sandbox's own post-run classification (sanitizer detection in
    ``sandbox_info``) reads ``result.stderr``, which file redirection
    leaves unset — re-run the same observe helper over the capped
    stderr and merge the stderr-derived keys. Enforcement-pattern
    detection (``blocked``) is not re-derived; witness verdicts never
    confirm from it.
    """
    stderr_text = proc.stderr or ""
    if not stderr_text:
        return
    try:
        from core.sandbox.observe import interpret_result
    except ImportError:
        return
    clone = subprocess.CompletedProcess(
        getattr(proc, "args", []), proc.returncode, None, stderr_text,
    )
    try:
        interpret_result(clone, label)
    except Exception:
        logger.debug(
            "capped stderr re-classification failed", exc_info=True,
        )
        return
    derived = getattr(clone, "sandbox_info", None) or {}
    info = getattr(proc, "sandbox_info", None)
    if info is None:
        proc.sandbox_info = derived
        return
    if derived.get("sanitizer") and not info.get("sanitizer"):
        info["sanitizer"] = derived["sanitizer"]
        if derived.get("crashed"):
            info["crashed"] = True
        extra = derived.get("evidence")
        if extra:
            existing = info.get("evidence") or ""
            info["evidence"] = (
                f"{existing} — {extra}" if existing else extra
            )


_CAP_STDOUT_NAME = "raptor-cap-stdout"
_CAP_STDERR_NAME = "raptor-cap-stderr"


def _sandbox_run_capped(
    sandbox_run: Callable,
    cmd: list[str],
    *,
    cap_dir: Path,
    stderr_anchors: tuple[bytes, ...] = (),
    settings: Mapping[str, str] | None = None,
    **kwargs,
) -> subprocess.CompletedProcess:
    """sandbox_run with bounded on-disk capture instead of pipes.

    Replaces ``sandbox_run(cmd, capture_output=True, text=True, ...)``.
    The sandbox facade does not plumb ``stdout=``/``stderr=`` file
    handles, so the redirection happens INSIDE the child command line:
    ``/bin/sh -c 'exec "$@" > out 2> err'`` — ``exec`` replaces the
    shell with the target, so exit codes and crash signals reach the
    parent (and the sandbox's rc-based classification) unchanged.

    *cap_dir* must be a directory that is writable inside the sandbox
    and visible to the parent afterwards — the caller's ``output=``
    dir (the sandbox's designated writable channel). Returns the
    CompletedProcess with ``stdout``/``stderr`` set to the CAPPED text
    and the stderr-derived ``sandbox_info`` keys re-merged.
    *stderr_anchors* are marker byte-strings whose surrounding context
    must survive the cap (harness sentinel, sanitizer reports); the
    full on-disk stream is scanned for them parent-side before the
    capped read. ``proc.stderr_truncated`` records whether any stderr
    byte was dropped so classification can refuse to conclude from a
    truncated stream. A runner that captured inline anyway
    (stub/injected runner) keeps its own already-in-memory text.
    *settings* are fixed, public options for the tool. The wrapper shell
    sets them: beside a live key the sandbox drops every name outside
    RAPTOR's allowlist from ``env=`` without a message.
    Exceptions (TimeoutExpired etc.) propagate exactly as before.
    """
    import shlex

    out_path = Path(cap_dir) / _CAP_STDOUT_NAME
    err_path = Path(cap_dir) / _CAP_STDERR_NAME
    script = "".join(
        f"export {name}={shlex.quote(value)}; "
        for name, value in (settings or {}).items()
    ) + (
        'exec "$@" > ' + shlex.quote(str(out_path))
        + " 2> " + shlex.quote(str(err_path))
    )
    wrapped = ["/bin/sh", "-c", script, cmd[0], *cmd]
    # Under the sandbox CLI --audit flag, the throwaway cap_dir passed
    # as output= would become the tracer's evidence destination — swept
    # with the scratch when the step completes. Route audit evidence to
    # the run's persistent output dir instead (audit-signal only, no
    # Landlock impact). Ambient via execute_witness(); every witness
    # step (compile and run) funnels through here.
    audit_run_dir = _AUDIT_RUN_DIR.get()
    if audit_run_dir and "audit_run_dir" not in kwargs:
        kwargs["audit_run_dir"] = audit_run_dir
    deadline_limited = False
    try:
        if _DEADLINE.get() is not None:
            ceiling = kwargs["timeout"]
            kwargs["timeout"] = _stage_timeout(ceiling)
            deadline_limited = kwargs["timeout"] < ceiling
        try:
            from core.sandbox import keeps_exploits_contained
            kwargs.setdefault("keep_limits", keeps_exploits_contained())
            proc = sandbox_run(wrapped, **kwargs)
        except subprocess.TimeoutExpired:
            if deadline_limited:
                raise _DeadlineExpired from None
            raise
        if proc.stdout is None:
            proc.stdout, _ = _read_capped(out_path, keep_tail=False)
        if proc.stderr is None:
            proc.stderr, stderr_truncated = _read_capped(
                err_path, keep_tail=True, anchors=stderr_anchors,
            )
            proc.stderr_truncated = stderr_truncated
            _merge_capped_stderr_classification(
                proc,
                str(kwargs.get("caller_label") or "audit-dark-verify"),
            )
        return proc
    finally:
        for leftover in (out_path, err_path):
            with contextlib.suppress(OSError):
                leftover.unlink()


def _is_cargo_home(path: str) -> bool:
    """True when *path* is the cargo home directory.

    ``_resolve_rustc``'s fallback can hand back the ``bin/rustc``
    proxy under the cargo home; granting that bin dir's PARENT would
    expose the registry credential store (``credentials`` /
    ``credentials.toml``) to target-derived code — the compile step
    honours ``include_str!`` reads and witness stdout is persisted, so
    that grant is a straight exfil channel. Recognise the cargo home
    by its configured location ($CARGO_HOME, default ``~/.cargo``) or
    by the credential files it directly holds; the bin dir grant alone
    is enough to exec the proxy.
    """
    real = os.path.realpath(path)
    cargo_home = os.environ.get("CARGO_HOME") or os.path.join(
        os.path.expanduser("~"), ".cargo")
    if real == os.path.realpath(cargo_home):
        return True
    return any(
        os.path.isfile(os.path.join(real, name))
        for name in ("credentials", "credentials.toml")
    )


def _toolchain_read_paths(binary: str | None) -> Sequence[str | PythonRuntimeAlias]:
    """Read-allowance roots for a toolchain binary under restrict_reads.

    Every witness step runs with ``restrict_reads=True`` — on
    Landlock-only hosts (no mount namespace) that flag is the only
    thing keeping ``$HOME`` credentials out of reach of the untrusted
    code, and witness stdout is echoed into match_detail and persisted,
    so an unrestricted read is a straight exfil channel.  The
    restricted allowlist covers the system prefixes (/usr, /lib, /etc,
    ...) but not user-local toolchain installs (rustup, nvm, sdkman,
    venvs).  For the running Python interpreter the canonical helper
    knows the prefix layout; for anything else grant the resolved
    binary's bin dir plus its parent (the runtime root holding the
    sibling lib/ tree).  ``$HOME`` itself, any ancestor of it, or a
    folder that many programs share (``~/.local``) is never granted:
    that would reopen the exact channel restrict_reads closes.  Neither is the cargo home (see :func:`_is_cargo_home`):
    its bin dir is grantable, the credential-holding root is not.
    """
    if not binary:
        return []
    resolved = os.path.realpath(shutil.which(binary) or binary)
    if resolved == os.path.realpath(sys.executable):
        try:
            from core.sandbox.python_paths import python_runtime_tool_paths
        except ImportError:
            return []
        return python_runtime_tool_paths()
    paths: list[str] = []
    from core.sandbox.tool_folders import is_shared_folder
    bin_dir = os.path.dirname(resolved)
    # The folder above belongs to the tool only in the usual bin layout.
    prefix = os.path.dirname(bin_dir) if os.path.basename(bin_dir) == "bin" else ""
    for cand in (bin_dir, prefix):
        if not cand or not os.path.isdir(cand):
            continue
        if any(cand == p.rstrip("/") or cand.startswith(p)
               for p in _SYSTEM_TOOLCHAIN_PREFIXES):
            continue
        if is_shared_folder(cand):
            continue
        if _is_cargo_home(cand):
            continue
        if cand not in paths:
            paths.append(cand)
    return paths


def _sandbox_exec_path(binary: str, granted: Sequence[str | PythonRuntimeAlias]) -> str:
    """Invocation path for *binary* that resolves inside the sandbox view.

    The mount-namespace backend resolves argv[0] LITERALLY inside the
    new rootfs: only the system prefixes, target/output, and the
    ``tool_paths`` grants exist there, and host /tmp is shadowed by a
    private tmpfs. ``shutil.which`` (and the rustc sysroot probe) can
    hand back a symlink that lives outside every one of those roots yet
    points into a covered one — a rustup-style toolchain dir symlinking
    the distro compiler, a version-manager shim dir symlinking the real
    install. The symlink file itself is then invisible in-sandbox
    (ENOENT at exec, "exec: ...: not found") while its target would run
    fine, and :func:`_toolchain_read_paths` grants nothing extra
    because it (correctly) reasons about the RESOLVED location. Invoke
    the resolved binary directly in that case.

    Narrowing-only, and never a grant change: the rewrite target must
    already be covered (a system prefix, or one of the *granted* roots
    the caller is about to pass as ``tool_paths``) and must keep the
    same basename (argv[0]-dispatching multi-call binaries — busybox
    applets, rustup proxy hardlinks — must not be invoked under the
    wrong name). A chain that ends anywhere else is returned unchanged
    and stays subject to the sandbox's own denial. Scope that
    guarantee honestly for the real call sites: ``granted`` is derived
    FROM the resolved target by :func:`_toolchain_read_paths`, so a
    chain ending in an ordinary user-local install root (a version
    manager under a ``$HOME`` subdirectory — the intended case) IS
    covered and WILL run, exactly as the operator's PATH directed and
    exactly as the Landlock lane always ran it (Landlock resolves
    symlinks to the final file). What stays refused is what the grant
    derivation itself refuses — ``$HOME`` itself and its ancestors,
    ``/`` — plus basename-changing chains. The security property is
    therefore not "hostile destinations are blocked" (argv[0] never
    derives from scanned-repo content in the first place: it comes
    from the operator's PATH, the sysroot probe of the operator's own
    toolchain, or ``sys.executable``); it is "no new grants": this
    helper only picks WHICH already-covered path names the tool, and
    the mount and Landlock rule sets are computed exactly as before.
    The running Python interpreter is exempt: a venv python derives
    ``sys.prefix`` from its literal symlink path, and
    ``python_runtime_tool_paths`` already grants that literal location.
    """
    if not binary or not os.path.isabs(binary):
        return binary
    resolved = os.path.realpath(binary)
    if resolved == binary:
        return binary
    if resolved == os.path.realpath(sys.executable):
        return binary

    def _covered(path: str) -> bool:
        if any(path.startswith(p) for p in _SYSTEM_TOOLCHAIN_PREFIXES):
            return True
        for root in granted:
            if not root:
                continue
            root = root.rstrip("/")
            if root and (path == root or path.startswith(root + "/")):
                return True
        return False

    if _covered(binary):
        return binary
    if (_covered(resolved)
            and os.path.basename(resolved) == os.path.basename(binary)):
        return resolved
    return binary


def _sandboxed_compile(
    sandbox_run: Callable,
    compile_cmd: list[str],
    *,
    target_root: Path,
    work_dir: Path,
    caller_label: str,
    env: dict | None = None,
    settings: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess:
    """Run a compile step in the same sandbox shape as the run steps.

    Network blocked, env sanitised (get_safe_env by default; a caller env
    is stripped of DANGEROUS_ENV_VARS via strict_env), reads/writes
    confined by the same policy as the run steps: toolchain + target_root
    + the throwaway work_dir.  restrict_reads=True keeps $HOME unreadable
    even on Landlock-only hosts where the mount namespace is unavailable
    — the compile executes target-derived code, so it gets the read
    restriction too.

    work_dir is passed as ``output`` — the sandbox's designated writable
    channel — because the compiler writes into it (object files, rustc
    rmeta scratch, javac .class files, GOPATH/GOCACHE). ``tool_paths``
    is a READ-ONLY grant: under mount-namespace isolation it becomes a
    read-only bind, and a compile writing through it fails with EROFS
    ("couldn't create a temp dir: Read-only file system"). That write
    used to sneak through only because the read-only remount of a
    /tmp-resident bind failed EPERM (clearing the host mount's locked
    nosuid/nodev flags) and fell back to Landlock, whose baseline allows
    /tmp — a hole closed when read-only remounts started preserving
    locked flags. work_dir stays in ``tool_paths`` as well: under
    restrict_reads the Landlock read allowlist is built from
    target + readable_paths + tool_paths (``output`` grants writes, not
    reads), and the mount layer skips the read-only stacking for paths
    equal to target/output, so the pair yields exactly read+write on
    work_dir and read-only everywhere else.
    """
    kwargs: dict = {}
    if env is not None:
        kwargs["env"] = env
        kwargs["strict_env"] = True
    tool_reads = [str(work_dir), *_toolchain_read_paths(compile_cmd[0])]
    return _sandbox_run_capped(
        sandbox_run,
        [_sandbox_exec_path(compile_cmd[0], tool_reads), *compile_cmd[1:]],
        # work_dir doubles as the capture dir — it is the compile's
        # output= channel (writable inside the sandbox, parent-visible).
        cap_dir=work_dir,
        settings=settings,
        block_network=True,
        restrict_reads=True,
        target=str(target_root),
        output=str(work_dir),
        timeout=_COMPILE_TIMEOUT_S,
        caller_label=caller_label,
        tool_paths=tool_reads,
        **kwargs,
    )


# ---------------------------------------------------------------------------
# Shared: interpreted-language script runner
# ---------------------------------------------------------------------------


def _run_script_witness(
    spec: DarkWitnessSpec,
    script: str,
    *,
    suffix: str,
    cmd_prefix: list[str],
    target_root: Path,
    timeout_s: int,
    language: str,
    expected_token: str = "",
) -> DarkVerifyResult:
    """Write a script to disk, run it in the sandbox, classify output.

    The script lives in its OWN temp directory, not as a bare file in
    /tmp: under mount-namespace isolation the sandbox shadows /tmp with
    a private tmpfs, and a ``tool_paths`` entry of /tmp itself is not
    bind-mounted wholesale — the interpreter then cannot see its script
    at all ("no output from witness" on every mount-ns host, while
    Landlock-only hosts worked). A dedicated subdirectory IS
    bind-mounted read-only into the sandbox view.
    """
    script_dir = None
    try:
        script_dir = Path(
            tempfile.mkdtemp(prefix="raptor_dark_", dir=exec_workdir()))
        script_file = script_dir / f"witness{suffix}"
        script_file.write_text(script, encoding="utf-8")

        sandbox_run = _import_sandbox_run()
        if sandbox_run is None:
            return _sandbox_refusal_result(spec, language)
        cap_dir = Path(tempfile.mkdtemp(
            prefix="raptor_dark_cap_", dir=exec_workdir()))
        try:
            tool_reads = [str(script_dir),
                          *_toolchain_read_paths(cmd_prefix[0])]
            proc = _sandbox_run_capped(
                sandbox_run,
                [_sandbox_exec_path(cmd_prefix[0], tool_reads),
                 *cmd_prefix[1:], str(script_file)],
                cap_dir=cap_dir,
                block_network=True,
                restrict_reads=True,
                target=str(target_root),
                # The capture dir is the run's writable channel — the
                # sandbox binds output= read-write and parent-visible.
                output=str(cap_dir),
                timeout=timeout_s,
                caller_label=f"audit-dark-verify-{language}",
                tool_paths=tool_reads,
            )
        finally:
            shutil.rmtree(cap_dir, ignore_errors=True)

        stdout = (proc.stdout or "")[:_MAX_OUTPUT_BYTES]
        return _classify_json_output(
            spec, stdout, language, expected_token=expected_token)

    except subprocess.TimeoutExpired:
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="inconclusive",
            language=language,
            match_detail=f"witness timed out after {timeout_s}s",
        )
    except Exception as exc:
        logger.debug("%s witness failed: %s", language, exc, exc_info=True)
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language=language,
            match_detail=f"execution failed: {type(exc).__name__}: {exc}",
        )
    finally:
        if script_dir is not None:
            shutil.rmtree(script_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Shared: interpreted language via external binary
# ---------------------------------------------------------------------------


def _make_interpreted_executor(
    lang: str,
    *,
    binary_names: list[str],
    suffix: str,
    harness_fn: Callable,
    not_found_msg: str,
) -> Callable:
    """Factory for interpreted-language executors (Ruby, PHP, Lua, Perl)."""

    def executor(
        spec: DarkWitnessSpec,
        target_root: Path,
        timeout_s: int,
    ) -> DarkVerifyResult:
        interp = None
        for name in binary_names:
            interp = shutil.which(name)
            if interp:
                break
        if not interp:
            return DarkVerifyResult(
                finding_key=spec.finding_key, verdict="error", language=lang,
                match_detail=not_found_msg,
            )

        token = secrets.token_hex(8)
        harness_src = harness_fn(spec, target_root, witness_token=token)
        return _run_script_witness(
            spec, harness_src, suffix=suffix,
            cmd_prefix=[interp],
            target_root=target_root, timeout_s=timeout_s,
            language=lang, expected_token=token,
        )

    return executor


# ---------------------------------------------------------------------------
# Shared: native binary runner + classifier
# ---------------------------------------------------------------------------


def _run_native_binary(
    spec: DarkWitnessSpec,
    binary: Path,
    target_root: Path,
    timeout_s: int,
    lang: str,
    *,
    expected_token: str = "",
    sanitizers_active: bool = True,
) -> DarkVerifyResult:
    """Run a compiled binary and classify the result.

    ``sanitizers_active=False`` marks a binary built WITHOUT its
    sanitizers (the Rust executor's fallback build) — clean runs then
    lose refutation authority in the classifier.
    """
    from core.config import RaptorConfig
    env = RaptorConfig.get_safe_env()
    sanitizer_settings = {"ASAN_OPTIONS": "detect_leaks=0"}
    env.update(sanitizer_settings)
    sandbox_run = _import_sandbox_run()
    if sandbox_run is None:
        return _sandbox_refusal_result(spec, lang)
    # Anchored capture: the harness sentinel (token-bearing — cannot be
    # forged or spammed by the target) and the sanitizer-report family
    # marker must survive the stderr cap regardless of how much padding
    # the target prints around them; the eviction of either flipped
    # genuine crashes to inconclusive from stderr content alone.
    anchors: list[bytes] = [_SANITIZER_ANCHOR]
    if expected_token:
        anchors.insert(
            0, (_CALL_MARKER_PREFIX + expected_token).encode(),
        )
    cap_dir = Path(tempfile.mkdtemp(
        prefix="raptor_dark_cap_", dir=exec_workdir()))
    try:
        proc = _sandbox_run_capped(
            sandbox_run,
            [str(binary)],
            cap_dir=cap_dir,
            stderr_anchors=tuple(anchors),
            settings=sanitizer_settings,
            block_network=True,
            restrict_reads=True,
            target=str(target_root),
            output=str(cap_dir),
            # The binary under test is target-derived: same
            # fresh-procfs contract as run_untrusted().
            require_fresh_procfs=_fresh_procfs_required(),
            timeout=timeout_s,
            caller_label="audit-dark-verify-native",
            tool_paths=[str(binary.parent)],
            env=env,
            strict_env=True,
        )
    finally:
        shutil.rmtree(cap_dir, ignore_errors=True)

    sandbox_info = getattr(proc, "sandbox_info", None)
    return _classify_native_output(
        spec, proc, sandbox_info, lang, expected_token=expected_token,
        sanitizers_active=sanitizers_active)


# One sanitizer report line: the bug-type-and-context tail of an
# `ERROR:`/`WARNING:`/`SUMMARY:` sanitizer header (ASAN
# "heap-buffer-overflow on address 0x...", TSAN "data race (pid=...)").
# Full-line capture, not `(\S+)`: multi-word bug types must stay
# matchable by substring.
_SANITIZER_REPORT_RE = re.compile(
    r"(?:ERROR|WARNING|SUMMARY): \w*Sanitizer:? ([^\n]+)"
)

def _window_sanitizer_reports(window_text: str) -> list[str]:
    """Sanitizer report lines (lowercased, deduplicated, order kept)
    inside a verified stderr window.

    No extraction cap: the window text is already bounded by the
    capture machinery, so the result is inherently bounded — a fixed
    cap N would hand report-line spam a new suppression lever (N
    forged lines push the genuine report, typically LAST because the
    sanitizer aborts at the fault, out of the match set)."""
    return list(dict.fromkeys(
        m.group(1).lower()
        for m in _SANITIZER_REPORT_RE.finditer(window_text)
    ))


def _sanitizer_matches(
    expected: str,
    detail: dict,
    window_reports: list[str] | None = None,
) -> bool:
    """True when the observed sanitizer report matches the witness's
    stated expectation.

    ``expected`` is the LLM-predicted error type (e.g.
    ``"heap-buffer-overflow"``) or a sanitizer family name
    (``"asan"``). The sandbox classifier reports the family in
    ``detail["sanitizer"]`` and the report's bug type inside
    ``detail["evidence"]`` (``"AddressSanitizer: heap-buffer-overflow"``).

    ``window_reports``: when the pre-call sentinel is verified, the
    report lines extracted from the POST-sentinel stderr window. They
    are authoritative for type matching — the whole-stream evidence
    string is first-match-derived, so a decoy `ERROR:
    AddressSanitizer: <wrong-type>` line printed before the real
    report would rename a genuine crash's bug type (flipping confirmed
    to inconclusive), and a forged expected-type line planted BEFORE
    the sentinel would match a report the target call never produced.
    An EMPTY list is still authoritative: a verified window whose
    "Sanitizer" text carries no report-shaped line (bare mentions
    only) fails the type match rather than falling back to the
    whole-stream evidence — the fallback would hand pre-sentinel
    forgeries the match back. Only ``None`` (no verified window at
    all: legacy token-less callers) uses the evidence substring check.
    """
    exp = (expected or "").strip().lower()
    if not exp:
        return False
    family = str(detail.get("sanitizer", "")).strip().lower()
    if exp == family:
        return True
    if window_reports is not None:
        return any(exp in report for report in window_reports)
    evidence = str(detail.get("evidence", "")).lower()
    return bool(evidence) and exp in evidence


def _classify_native_output(
    spec: DarkWitnessSpec,
    proc: subprocess.CompletedProcess,
    sandbox_info: dict | None,
    lang: str,
    *,
    expected_token: str = "",
    sanitizers_active: bool = True,
) -> DarkVerifyResult:
    """Classify output from a native binary execution.

    Confirmation is bound to the witness's stated expectation: a
    sanitizer report must match ``expected_sanitizer`` when one was
    predicted, and a crash only confirms when the witness predicted a
    crash. An unpredicted crash/report proves the *witness* is wrong
    about the mechanism, not that the hypothesis is right — it never
    confirms (a harness bug, a bad argument expression, or an
    unrelated defect all crash too).

    When *expected_token* is set, a crash/sanitizer signal additionally
    only confirms if the harness's pre-call sentinel
    (``__raptor_witness_start__:<token>``) reached stderr first — the
    signal must come from the target call, not from anything that ran
    before it (setup code, constructors, initializers).
    """
    from core.witness.sandbox_outcome import outcome_from_sandbox_info
    from core.witness.types import WitnessOutcome

    outcome, detail = outcome_from_sandbox_info(sandbox_info, proc.returncode)

    stderr_full = proc.stderr or ""
    stderr_truncated = bool(getattr(proc, "stderr_truncated", False)) or (
        _TRUNCATION_MARKER in stderr_full
    )

    call_reached = True
    sanitizer_after_call = True
    window_reports: list[str] | None = None
    if expected_token:
        stderr_text = proc.stderr or ""
        marker = _CALL_MARKER_PREFIX + expected_token
        marker_at = stderr_text.find(marker)
        call_reached = marker_at >= 0
        if call_reached and outcome == WitnessOutcome.SANITIZER_REPORT:
            # The report must come from the target call, not from
            # anything that ran before the sentinel: setup expressions
            # execute pre-sentinel and may write to stderr, so a
            # forged sanitizer line planted there must not match. A
            # real sanitizer aborts at the faulting instruction —
            # inside the target call, after the sentinel.
            post = stderr_text[marker_at + len(marker):]
            sanitizer_after_call = "Sanitizer" in post
            # Anchor bug-type matching to the verified window too:
            # the sandbox classifier's evidence string is first-match
            # over the WHOLE stream, so a decoy line before the real
            # report (or before the sentinel) steers it. The window's
            # report lines are authoritative — including when EMPTY
            # (a real post-sentinel sanitizer always prints a
            # report-shaped header line; bare "Sanitizer" mentions
            # with the only report-shaped text pre-sentinel are a
            # forgery, not a crash).
            window_reports = _window_sanitizer_reports(post)

    if stderr_truncated:
        # A truncated stream may only classify when the markers the
        # verdict hangs on demonstrably survived the cap. When the
        # sentinel (or the predicted sanitizer report) was NOT found
        # in the retained stream, its absence proves nothing — the
        # marker may sit in the dropped bytes — so the answer is
        # ``error`` (re-run with a larger capture cap), never a
        # silent inconclusive/clean/refuted.
        sentinel_lost = bool(expected_token) and not call_reached
        sanitizer_lost = (
            bool(spec.expected_sanitizer)
            and outcome != WitnessOutcome.SANITIZER_REPORT
            and "Sanitizer" not in stderr_full
        )
        if sentinel_lost or sanitizer_lost:
            return DarkVerifyResult(
                finding_key=spec.finding_key, verdict="error",
                language=lang,
                match_detail=(
                    "stderr exceeded the capture cap and the "
                    + ("harness sentinel" if sentinel_lost
                       else "predicted sanitizer report")
                    + " was not found in the retained stream — "
                    "truncated output must not classify; re-run "
                    "with a larger capture cap"
                ),
            )

    if outcome in (
        WitnessOutcome.SANITIZER_REPORT, WitnessOutcome.EXIT_SIGNAL,
    ) and not call_reached:
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="inconclusive",
            language=lang,
            match_detail=(
                "crash/sanitizer signal observed BEFORE the target call "
                "(pre-call sentinel absent) — setup-phase failure, not "
                "accepted as confirmation"
            ),
        )

    if outcome == WitnessOutcome.SANITIZER_REPORT and not sanitizer_after_call:
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="inconclusive",
            language=lang,
            match_detail=(
                "sanitizer text observed only BEFORE the pre-call "
                "sentinel — not produced by the target call; not "
                "accepted as confirmation"
            ),
        )

    if outcome == WitnessOutcome.SANITIZER_REPORT:
        sanitizer_type = detail.get("sanitizer", "")
        if spec.expected_sanitizer:
            if _sanitizer_matches(
                spec.expected_sanitizer, detail, window_reports,
            ):
                return DarkVerifyResult(
                    finding_key=spec.finding_key,
                    verdict="confirmed",
                    violation_observed=bool(expected_token and sanitizers_active and window_reports),
                    language=lang,
                    actual_exception=f"sanitizer: {sanitizer_type}",
                    match_detail=(
                        f"sanitizer report matches prediction "
                        f"({spec.expected_sanitizer})"
                    ),
                )
            return DarkVerifyResult(
                finding_key=spec.finding_key,
                verdict="inconclusive",
                language=lang,
                actual_exception=f"sanitizer: {sanitizer_type}",
                match_detail=(
                    f"sanitizer fired ({sanitizer_type}) but does not "
                    f"match expected {spec.expected_sanitizer}"
                ),
            )
        if spec.expected_crash:
            return DarkVerifyResult(
                finding_key=spec.finding_key,
                verdict="confirmed",
                violation_observed=bool(expected_token and sanitizers_active and window_reports),
                language=lang,
                actual_exception=f"sanitizer: {sanitizer_type}",
                match_detail=f"ASan/UBSan fired: {sanitizer_type}",
            )
        return DarkVerifyResult(
            finding_key=spec.finding_key,
            verdict="inconclusive",
            language=lang,
            actual_exception=f"sanitizer: {sanitizer_type}",
            match_detail=(
                f"unexpected sanitizer report ({sanitizer_type}) — "
                f"witness predicted no crash; not accepted as "
                f"confirmation"
            ),
        )

    if outcome == WitnessOutcome.EXIT_SIGNAL:
        signal = detail.get("signal", "unknown")
        if detail.get("resource_exceeded") or detail.get("seccomp_killed"):
            return DarkVerifyResult(
                finding_key=spec.finding_key, verdict="inconclusive",
                language=lang,
                actual_exception=f"signal: {signal}",
                match_detail=(
                    f"process killed by {signal} (resource limit / "
                    f"seccomp), not a target crash"
                ),
            )
        if spec.expected_crash:
            return DarkVerifyResult(
                finding_key=spec.finding_key, verdict="confirmed",
                language=lang,
                actual_exception=f"signal: {signal}",
                match_detail=f"crash signal {signal} matches prediction",
            )
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="inconclusive",
            language=lang,
            actual_exception=f"signal: {signal}",
            match_detail=(
                f"unexpected crash ({signal}) — witness predicted "
                f"normal completion; not accepted as confirmation"
            ),
        )

    stdout = (proc.stdout or "")[:_MAX_OUTPUT_BYTES]
    if spec.expected_crash:
        if not sanitizers_active:
            # Non-instrumented fallback build (rustc without -Z
            # sanitizer support): a memory-safety crash the witness
            # predicted may simply not manifest without ASan.  A
            # clean exit there proves nothing — silent sanitizer loss
            # must not keep refutation authority.
            return DarkVerifyResult(
                finding_key=spec.finding_key, verdict="inconclusive",
                language=lang,
                actual_return=_esc(stdout[:200]),
                match_detail=(
                    "expected crash and the process exited normally — "
                    "but the fallback build carries no sanitizers, so "
                    "the predicted crash could not have been observed; "
                    "not a refutation"
                ),
            )
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="refuted",
            language=lang,
            actual_return=_esc(stdout[:200]),
            match_detail="expected crash but process exited normally",
        )
    return _classify_json_output(
        spec, stdout, lang, expected_token=expected_token,
        sanitizers_active=sanitizers_active)


# ---------------------------------------------------------------------------
# Validate setup lines (C/C++/Rust)
# ---------------------------------------------------------------------------


# One variable declaration with a literal initializer fits in far
# less; the cap only exists so a hostile line can't feed the grammar
# regexes unbounded input.
_MAX_SETUP_LINE_CHARS = 4096


def _validate_setup(lines: list[str], lang: str = "c") -> str | None:
    """Declaration-only allowlist over setup lines (see the grammar
    block above ``validate_spec``). Returns a reason string on the
    first offending line, None when every line is acceptable."""
    checker = _SETUP_VALIDATORS.get(lang, _c_setup_line_error)
    for i, line in enumerate(lines):
        if len(str(line)) > _MAX_SETUP_LINE_CHARS:
            return (
                f"setup line {i} outside the declaration grammar "
                f"(line exceeds {_MAX_SETUP_LINE_CHARS} chars): "
                f"{str(line)[:60]}"
            )
        reason = checker(str(line))
        if reason:
            return (
                f"setup line {i} outside the declaration grammar "
                f"({reason}): {str(line)[:60]}"
            )
    return None


# ---------------------------------------------------------------------------
# Per-language executors
# ---------------------------------------------------------------------------


def _execute_python(
    spec: DarkWitnessSpec,
    target_root: Path,
    timeout_s: int,
) -> DarkVerifyResult:
    validation_error = validate_import_path(spec, target_root)
    if validation_error:
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language="python",
            match_detail=f"validation failed: {validation_error}",
        )
    token = secrets.token_hex(8)
    script = generate_witness_script(spec, target_root, witness_token=token)
    return _run_script_witness(
        spec, script, suffix=".py",
        cmd_prefix=[sys.executable],
        target_root=target_root, timeout_s=timeout_s,
        language="python", expected_token=token,
    )


def _execute_native(
    spec: DarkWitnessSpec,
    target_root: Path,
    timeout_s: int,
    *,
    lang: str = "c",
) -> DarkVerifyResult:
    setup_err = _validate_setup(spec.lang_config.get("setup_lines", []), lang)
    if setup_err:
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language=lang,
            match_detail=setup_err,
        )

    cc = "cc" if lang == "c" else "c++"
    if not shutil.which(cc):
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language=lang,
            match_detail=f"compiler not found: {cc}",
        )

    token = secrets.token_hex(8)
    harness_src = generate_c_harness(spec, target_root, witness_token=token)
    try:
        with scratch_dir("raptor_dark_c_", dir=exec_workdir()) as work_dir:
            ext = ".c" if lang == "c" else ".cpp"
            harness_file = work_dir / f"harness{ext}"
            harness_file.write_text(harness_src, encoding="utf-8")
            binary = work_dir / "harness_bin"

            source_file = target_root / spec.file
            compile_cmd = [
                cc, "-fsanitize=address,undefined", "-g", "-O0",
                "-o", str(binary),
                str(harness_file), str(source_file),
                "-lm",
            ]

            # The compile itself executes target-derived code paths
            # (#embed / .incbin can read any operator-readable file into
            # the binary), so it gets the same sandbox as the run step —
            # and fails closed.
            sandbox_run = _import_sandbox_run()
            if sandbox_run is None:
                return _sandbox_refusal_result(spec, lang)
            comp = _sandboxed_compile(
                sandbox_run, compile_cmd,
                target_root=target_root, work_dir=work_dir,
                caller_label=f"audit-dark-verify-{lang}-compile",
            )
            if comp.returncode != 0:
                return DarkVerifyResult(
                    finding_key=spec.finding_key, verdict="error",
                    language=lang,
                    match_detail=(
                        f"compilation failed: {_esc((comp.stderr or '')[:300])}"
                    ),
                )

            return _run_native_binary(
                spec, binary, target_root, timeout_s, lang,
                expected_token=token)

    except subprocess.TimeoutExpired as te:
        logger.warning(
            "C witness %s timed out (timeout=%ss): %s",
            spec.finding_key, timeout_s, te,
        )
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="inconclusive", language=lang,
            match_detail=f"compilation or execution timed out ({timeout_s}s)",
        )
    except Exception as exc:
        logger.debug("native witness failed: %s", exc, exc_info=True)
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language=lang,
            match_detail=f"execution failed: {type(exc).__name__}: {exc}",
        )


def _execute_c(spec: DarkWitnessSpec, target_root: Path, timeout_s: int) -> DarkVerifyResult:
    return _execute_native(spec, target_root, timeout_s, lang="c")


def _execute_cpp(spec: DarkWitnessSpec, target_root: Path, timeout_s: int) -> DarkVerifyResult:
    return _execute_native(spec, target_root, timeout_s, lang="cpp")


def _read_splice_source(target_root: Path, rel_file: str) -> str:
    """Contained, capped, fd-checked read of the target source that a
    harness splices into its own compile.

    ``rel_file`` is record-derived, so the join is containment-checked
    (an absolute value replaces the base under pathlib semantics,
    ``../`` escapes it); the open refuses FIFOs/devices instead of
    blocking; and oversize files REFUSE rather than truncate — a
    silently truncated source must never be compiled as if it were
    the real one. Raises ``OSError`` so the executors' existing
    error paths report the refusal.
    """
    from core.paths import confine
    from core.source import read_text_capped

    resolved = confine(target_root, rel_file)
    if resolved is None:
        msg = f"target source escapes the target root: {rel_file!r}"
        raise OSError(msg)
    got = read_text_capped(resolved, errors="strict")
    if got is None:
        msg = (
            f"target source unreadable or not a regular file: "
            f"{rel_file!r}"
        )
        raise OSError(msg)
    text, truncated = got
    if truncated:
        msg = f"target source exceeds the read cap: {rel_file!r}"
        raise OSError(msg)
    return text


def _execute_go(
    spec: DarkWitnessSpec,
    target_root: Path,
    timeout_s: int,
) -> DarkVerifyResult:
    go_bin = shutil.which("go")
    if not go_bin:
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language="go",
            match_detail="go compiler not found",
        )

    token = secrets.token_hex(8)
    harness_src = generate_go_harness(spec, target_root, witness_token=token)
    phase = "compilation"
    try:
        with scratch_dir("raptor_dark_go_", dir=exec_workdir()) as work_dir:
            harness_file = work_dir / "harness_main.go"
            harness_file.write_text(harness_src, encoding="utf-8")

            go_package = spec.lang_config.get("package", "main")
            build_files = [str(harness_file)]
            if go_package == "main":
                # spec.file is record-derived: contained + capped +
                # fd-checked regular. A truncated or escaping source
                # must never be spliced into the harness compile —
                # refuse via the existing error path (OSError shape).
                src_text = _read_splice_source(target_root, spec.file)
                src_text = re.sub(
                    r'(?m)^func\s+main\s*\(\s*\)\s*\{',
                    'func _original_main() {',
                    src_text,
                )
                target_copy = work_dir / "target_source.go"
                target_copy.write_text(src_text, encoding="utf-8")
                build_files.append(str(target_copy))

            from core.config import RaptorConfig
            safe_env = RaptorConfig.get_safe_env()
            safe_env["GOPATH"] = str(work_dir / "gopath")
            safe_env["GOCACHE"] = str(work_dir / "gocache")
            go_settings = {
                name: safe_env[name] for name in ("GOPATH", "GOCACHE")
            }

            binary = work_dir / "harness_bin"
            build_cmd = [go_bin, "build", "-o", str(binary)] + build_files
            # `go build` can execute target-derived code (cgo,
            # //go:generate tooling in odd setups) — sandbox it like the
            # run step, fail closed without one.  GOPATH/GOCACHE stay
            # redirected into the work area; strict_env strips
            # DANGEROUS_ENV_VARS on the way in.
            sandbox_run = _import_sandbox_run()
            if sandbox_run is None:
                return _sandbox_refusal_result(spec, "go")
            comp = _sandboxed_compile(
                sandbox_run, build_cmd,
                target_root=target_root, work_dir=work_dir,
                caller_label="audit-dark-verify-go-compile",
                env=safe_env,
                settings=go_settings,
            )
            if comp.returncode != 0:
                stderr = (comp.stderr or "")[:300]
                return DarkVerifyResult(
                    finding_key=spec.finding_key, verdict="error",
                    language="go",
                    match_detail=f"go build failed: {_esc(stderr)}",
                )

            phase = "execution"
            return _run_native_binary(
                spec, binary, target_root, timeout_s, "go",
                expected_token=token)

    except subprocess.TimeoutExpired as te:
        logger.warning(
            "Go witness %s %s timed out (timeout=%ss): %s",
            spec.finding_key, phase, te.timeout, te,
        )
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="inconclusive", language="go",
            match_detail=f"go {phase} timed out ({te.timeout}s)",
        )
    except Exception as exc:
        logger.debug("Go witness failed: %s", exc, exc_info=True)
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language="go",
            match_detail=f"execution failed: {type(exc).__name__}: {exc}",
        )


def _execute_js(
    spec: DarkWitnessSpec,
    target_root: Path,
    timeout_s: int,
) -> DarkVerifyResult:
    node_bin = shutil.which("node")
    if not node_bin:
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language="javascript",
            match_detail="node not found",
        )
    token = secrets.token_hex(8)
    harness_src = generate_js_harness(spec, target_root, witness_token=token)
    return _run_script_witness(
        spec, harness_src, suffix=".js",
        cmd_prefix=[node_bin],
        target_root=target_root, timeout_s=timeout_s,
        language="javascript", expected_token=token,
    )


def _execute_ts(
    spec: DarkWitnessSpec,
    target_root: Path,
    timeout_s: int,
) -> DarkVerifyResult:
    ts_runner = shutil.which("tsx") or shutil.which("ts-node")
    if ts_runner:
        cmd_prefix = [ts_runner]
    else:
        npx = shutil.which("npx")
        if npx:
            cmd_prefix = [npx, "tsx"]
        else:
            return DarkVerifyResult(
                finding_key=spec.finding_key, verdict="error",
                language="typescript",
                match_detail="tsx/ts-node/npx not found",
            )
    token = secrets.token_hex(8)
    harness_src = generate_ts_harness(spec, target_root, witness_token=token)
    return _run_script_witness(
        spec, harness_src, suffix=".ts",
        cmd_prefix=cmd_prefix,
        target_root=target_root, timeout_s=timeout_s,
        language="typescript", expected_token=token,
    )


# Bound on proxy hops in _resolve_rustc: which() result -> wrapper ->
# rustup proxy -> toolchain compiler is 3; one spare for exotic stacks.
_RUSTC_RESOLVE_MAX_HOPS = 4


def _resolve_rustc() -> str | None:
    """Resolve the real rustc binary, seeing through proxy layers.

    rustup installs ``rustc`` as a proxy (a hardlink of the multi-call
    ``rustup`` binary): at run time it reads the ``$RUSTUP_HOME``
    (default ``~/.rustup``) settings and re-execs the selected
    toolchain's compiler from ``toolchains/<tc>/bin/rustc``. The
    witness compile runs under ``restrict_reads`` with only the
    *invoked* binary's own directories granted
    (:func:`_toolchain_read_paths`), so the proxy's settings read and
    toolchain exec are denied and every Rust witness collapses to
    ``verdict="error"`` ("compilation failed") on rustup-managed hosts
    — while system installs under /usr keep working. Ask the proxy
    for its sysroot on the host (the operator's own toolchain — the
    same trust as ``shutil.which``) and invoke the real compiler
    directly; the sysroot then IS the granted read root, covering the
    sibling lib/ tree the compile needs.

    Resolution must reach a fixed point, not stop after one hop:
    wrapper shims can layer (a site-local rustc wrapper dispatching to
    a rustup-managed install), and then ``<sysroot>/bin/rustc`` from
    the first probe is itself a proxy whose settings read the sandbox
    denies. A candidate is the real compiler only when it lives inside
    the sysroot it reports — a proxy always reports a sysroot
    elsewhere — so keep probing until a candidate passes that check
    (bounded by ``_RUSTC_RESOLVE_MAX_HOPS``).
    """
    rustc = shutil.which("rustc")
    if not rustc:
        return None
    for _ in range(_RUSTC_RESOLVE_MAX_HOPS):
        # System installs (/usr/bin/rustc etc.) are no rustup proxies
        # and live inside the sandbox's default read allowlist — even a
        # distro proxy under /usr can read its own settings there. Only
        # probe when rustc resolves OUTSIDE the system prefixes
        # (rustup's ~/.cargo/bin layout), keeping the host-side probe
        # off the common path.
        resolved = os.path.realpath(rustc)
        if any(resolved.startswith(p) for p in _SYSTEM_TOOLCHAIN_PREFIXES):
            return rustc
        try:
            from core.config import RaptorConfig
            env = RaptorConfig.get_safe_env()
            timeout = _stage_timeout(_COMPILE_TIMEOUT_S)
            try:
                proc = subprocess.run(
                    [rustc, "--print", "sysroot"],
                    capture_output=True, text=True, timeout=timeout, env=env,
                )
            except subprocess.TimeoutExpired:
                if timeout < _COMPILE_TIMEOUT_S:
                    raise _DeadlineExpired from None
                raise
        except (OSError, subprocess.SubprocessError):
            return rustc
        sysroot = (proc.stdout or "").strip()
        if proc.returncode != 0 or not sysroot:
            return rustc
        real = Path(sysroot) / "bin" / "rustc"
        if not real.is_file():
            return rustc
        # Real compiler: lives inside the sysroot it reports (rustup's
        # toolchains/<tc>/bin/rustc under toolchains/<tc>). A proxy
        # resolves elsewhere (~/.cargo/bin) — probe IT next.
        if os.path.realpath(real).startswith(
                os.path.realpath(sysroot) + os.sep):
            return str(real)
        if str(real) == rustc:
            return rustc  # self-reporting proxy: no progress possible
        rustc = str(real)
    return rustc


def _execute_rust(
    spec: DarkWitnessSpec,
    target_root: Path,
    timeout_s: int,
) -> DarkVerifyResult:
    # Fail closed BEFORE the host-side sysroot probe: with no sandbox
    # nothing may execute — not even the trusted-toolchain probe.
    sandbox_run = _import_sandbox_run()
    if sandbox_run is None:
        return _sandbox_refusal_result(spec, "rust")

    rustc = _resolve_rustc()
    if not rustc:
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language="rust",
            match_detail="rustc not found",
        )

    setup_err = _validate_setup(
        spec.lang_config.get("setup_lines", []), "rust")
    if setup_err:
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language="rust",
            match_detail=setup_err,
        )

    token = secrets.token_hex(8)
    harness_src = generate_rust_harness(spec, target_root, witness_token=token)
    try:
        with scratch_dir("raptor_dark_rs_", dir=exec_workdir()) as work_dir:
            harness_file = work_dir / "harness.rs"
            harness_file.write_text(harness_src, encoding="utf-8")
            binary = work_dir / "harness_bin"

            # rustc accepts exactly one crate root, so the harness pulls
            # the target in via include!("target_source.rs") — copy the
            # source next to the harness under that fixed name (contract
            # with generate_rust_harness). Copying into work_dir also
            # keeps the compile read-set minimal. Rename any target fn
            # main so it cannot collide with the harness main once
            # spliced into the same crate (same idiom as the Go
            # executor).
            source_copy = work_dir / "target_source.rs"
            src_content = _read_splice_source(target_root, spec.file)
            src_content = re.sub(
                r'(?m)^fn\s+main\s*\(\s*\)',
                'fn _original_main()',
                src_content,
            )
            source_copy.write_text(src_content, encoding="utf-8")
            # -C panic=abort: a panicking witness must register as a
            # crash. Default unwind exits with code 101 (no signal),
            # which the shared classifier reads as a normal exit — abort
            # raises SIGABRT and flows through the existing EXIT_SIGNAL
            # path.
            compile_cmd = [
                rustc, "--edition", "2021",
                "-C", "panic=abort",
                "-Z", "sanitizer=address",
                "-g", "-o", str(binary),
                str(harness_file),
            ]

            # rustc executes target-derived code paths at compile time
            # (include_str!/include_bytes! read any operator-readable
            # file into the binary) — sandbox the compile like the run
            # step; the fail-closed check already ran up top.
            comp = _sandboxed_compile(
                sandbox_run, compile_cmd,
                target_root=target_root, work_dir=work_dir,
                caller_label="audit-dark-verify-rust-compile",
            )

            asan_active = True
            if comp.returncode != 0:
                compile_cmd_simple = [
                    rustc, "--edition", "2021",
                    "-C", "panic=abort",
                    "-g", "-o", str(binary),
                    str(harness_file),
                ]
                comp = _sandboxed_compile(
                    sandbox_run, compile_cmd_simple,
                    target_root=target_root, work_dir=work_dir,
                    caller_label="audit-dark-verify-rust-compile",
                )
                if comp.returncode != 0:
                    return DarkVerifyResult(
                        finding_key=spec.finding_key, verdict="error",
                        language="rust",
                        match_detail=(
                            f"compilation failed: {_esc((comp.stderr or '')[:300])}"
                        ),
                    )
                # Fallback build succeeded WITHOUT -Z sanitizer=address
                # (stable rustc): the run can still confirm (a real
                # panic/segfault stands on its own), but a clean run
                # must not refute — silent sanitizer loss must never
                # keep refutation authority.
                asan_active = False

            return _run_native_binary(
                spec, binary, target_root, timeout_s, "rust",
                expected_token=token, sanitizers_active=asan_active)

    except subprocess.TimeoutExpired as te:
        logger.warning(
            "Rust witness %s timed out (timeout=%ss): %s",
            spec.finding_key, timeout_s, te,
        )
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="inconclusive",
            language="rust",
            match_detail=f"compilation or execution timed out ({timeout_s}s)",
        )
    except Exception as exc:
        logger.debug("Rust witness failed: %s", exc, exc_info=True)
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language="rust",
            match_detail=f"execution failed: {type(exc).__name__}: {exc}",
        )


def _execute_java(
    spec: DarkWitnessSpec,
    target_root: Path,
    timeout_s: int,
) -> DarkVerifyResult:
    javac = shutil.which("javac")
    java_bin = shutil.which("java")
    if not javac or not java_bin:
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language="java",
            match_detail="javac/java not found",
        )

    token = secrets.token_hex(8)
    harness_src = generate_java_harness(spec, target_root, witness_token=token)
    try:
        with scratch_dir("raptor_dark_java_", dir=exec_workdir()) as work_dir:
            harness_file = work_dir / "DarkWitnessHarness.java"
            harness_file.write_text(harness_src, encoding="utf-8")

            source_file = target_root / spec.file

            # -proc:none: javac auto-discovers annotation processors from
            # the compile classpath — which includes target_root — and
            # RUNS them at compile time.  Disabling processing means
            # target classes never execute inside javac, even in the
            # sandbox (belt and braces, and faster).
            #
            # -d work_dir: without it javac writes each .class next to
            # its source — including the TARGET's class into the
            # read-only target tree, failing "error while writing ...:
            # Read-only file system" (that write only ever succeeded
            # through the /tmp-resident read-only-bind remount hole,
            # see _sandboxed_compile). work_dir is the compile step's
            # writable surface and already leads the run classpath.
            compile_cmd = [
                javac, "-proc:none", "-d", str(work_dir), "-cp",
                f"{work_dir}:{source_file.parent}:{target_root}",
                str(harness_file), str(source_file),
            ]

            sandbox_run = _import_sandbox_run()
            if sandbox_run is None:
                return _sandbox_refusal_result(spec, "java")
            comp = _sandboxed_compile(
                sandbox_run, compile_cmd,
                target_root=target_root, work_dir=work_dir,
                caller_label="audit-dark-verify-java-compile",
            )
            if comp.returncode != 0:
                return DarkVerifyResult(
                    finding_key=spec.finding_key, verdict="error",
                    language="java",
                    match_detail=(
                        f"compilation failed: {_esc((comp.stderr or '')[:300])}"
                    ),
                )

            run_tool_reads = [str(work_dir),
                              *_toolchain_read_paths(java_bin)]
            run_cmd = [
                _sandbox_exec_path(java_bin, run_tool_reads), "-cp",
                f"{work_dir}:{source_file.parent}:{target_root}",
                "DarkWitnessHarness",
            ]

            cap_dir = Path(tempfile.mkdtemp(
                prefix="raptor_dark_cap_", dir=exec_workdir()))
            try:
                proc = _sandbox_run_capped(
                    sandbox_run,
                    run_cmd,
                    cap_dir=cap_dir,
                    block_network=True,
                    restrict_reads=True,
                    target=str(target_root),
                    output=str(cap_dir),
                    timeout=timeout_s,
                    caller_label="audit-dark-verify-java",
                    tool_paths=run_tool_reads,
                )
            finally:
                shutil.rmtree(cap_dir, ignore_errors=True)

            stdout = (proc.stdout or "")[:_MAX_OUTPUT_BYTES]
            return _classify_json_output(
                spec, stdout, "java", expected_token=token)

    except subprocess.TimeoutExpired as te:
        logger.warning(
            "Java witness %s timed out (timeout=%ss): %s",
            spec.finding_key, timeout_s, te,
        )
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="inconclusive",
            language="java",
            match_detail=f"compilation or execution timed out ({timeout_s}s)",
        )
    except Exception as exc:
        logger.debug("Java witness failed: %s", exc, exc_info=True)
        return DarkVerifyResult(
            finding_key=spec.finding_key, verdict="error", language="java",
            match_detail=f"execution failed: {type(exc).__name__}: {exc}",
        )


# ---------------------------------------------------------------------------
# Dispatch table — factory-generated interpreted executors
# ---------------------------------------------------------------------------

_execute_ruby = _make_interpreted_executor(
    "ruby", binary_names=["ruby"], suffix=".rb",
    harness_fn=generate_ruby_harness, not_found_msg="ruby not found",
)

_execute_php = _make_interpreted_executor(
    "php", binary_names=["php"], suffix=".php",
    harness_fn=generate_php_harness, not_found_msg="php not found",
)

_execute_lua = _make_interpreted_executor(
    "lua", binary_names=["lua", "lua5.4", "lua5.3", "luajit"], suffix=".lua",
    harness_fn=generate_lua_harness, not_found_msg="lua not found",
)

_execute_perl = _make_interpreted_executor(
    "perl", binary_names=["perl"], suffix=".pl",
    harness_fn=generate_perl_harness, not_found_msg="perl not found",
)


# ---------------------------------------------------------------------------
# Master dispatch table
# ---------------------------------------------------------------------------

_EXECUTORS: dict[str, Callable[..., DarkVerifyResult]] = {
    "python": _execute_python,
    "c": _execute_c,
    "cpp": _execute_cpp,
    "go": _execute_go,
    "javascript": _execute_js,
    "typescript": _execute_ts,
    "ruby": _execute_ruby,
    "php": _execute_php,
    "rust": _execute_rust,
    "java": _execute_java,
    "lua": _execute_lua,
    "perl": _execute_perl,
}
