"""Bounded, data-only admission of captured compilation database entries.

Paths are lexical capture paths, not verified filesystem objects. No input is
opened and no executable is selected. Consumers must separately verify source
and header snapshots before expansion; these plans never authorise execution.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import posixpath
import re
import shlex

from core.build.macro_config import MacroConfig
from core.json import dumps_canonical, loads_bounded


@dataclass(frozen=True)
class CompilationLimits:
    max_bytes: int = 4 * 1024 * 1024
    max_entries: int = 4096
    max_tokens: int = 4096
    max_token_chars: int = 16384


@dataclass(frozen=True)
class CompilationPlan:
    entry_index: int
    source: str | None
    directory: str | None
    compiler_token: str | None
    # Ordered (option, operand) pairs preserve preprocessor search/action order.
    context: tuple[tuple[str, str], ...]
    status: str
    issues: tuple[str, ...]
    configuration_id: str
    source_snapshot_id: str | None = None
    tool_identity: str | None = None
    execution_allowed: bool = False
    persistent_cache_allowed: bool = False
    dependency_closure: str = "unknown"
    path_verification: str = "lexical-only"

    def macro_config(self) -> MacroConfig:
        """Return a fresh effective macro view for this configuration only."""
        defined: dict[str, str] = {}
        undefined: set[str] = set()
        for option, value in self.context:
            if option == "-D":
                name, sep, replacement = value.partition("=")
                defined[name] = replacement if sep else "1"
                undefined.discard(name)
            elif option == "-U":
                defined.pop(value, None)
                undefined.add(value)
        return MacroConfig(defined, frozenset(undefined), "compile_commands.json")


@dataclass(frozen=True)
class CompilationPlans:
    plans: tuple[CompilationPlan, ...]
    issues: tuple[str, ...] = ()
    omitted_entries: int = 0


_MACRO = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:=.*)?", re.DOTALL)
_UNDEF = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PATH_OPTIONS = ("-isystem", "-iquote", "-idirafter", "-include", "-imacros", "-isysroot", "--sysroot", "-I")
_VALUE_OPTIONS = ("--target", "-target", "-std", "-x", "-D", "-U")
_DANGEROUS = ("-fplugin", "-Xclang", "-Xpreprocessor", "-specs", "--config", "-B", "-wrapper", "-load", "-fmodule", "-Wl,", "-Wa,", "-Wp,")


def _path(value: str, directory: str, roots: tuple[str, ...]) -> str:
    if not value or any(ord(c) < 32 for c in value) or "\\" in value or re.match(r"^[A-Za-z]:", value):
        raise ValueError("unsupported-path")
    result = posixpath.normpath(posixpath.join(directory, value))
    if not any(result == root or result.startswith(root.rstrip("/") + "/") for root in roots):
        raise ValueError("outside-trust-scope")
    return result


def plan_compilation_database(
    captured: str | bytes, *, source_root: str,
    trusted_header_roots: tuple[str, ...] = (),
    source_snapshot_id: str | None = None, tool_identity: str | None = None,
    limits: CompilationLimits = CompilationLimits(),
) -> CompilationPlans:
    """Admit bounded captured data, retaining each row and conflicting variant.

    Explicit header roots admit lexical context only, never filesystem access.
    Snapshot/tool identities are caller assertions, never inferred from argv[0].
    Unknown options produce partial plans; dangerous driver controls refuse rows.
    All entry-budget losses are counted rather than silently discarded.
    """
    if any(value <= 0 for value in (limits.max_bytes, limits.max_entries, limits.max_tokens, limits.max_token_chars)):
        raise ValueError("limits must be positive")
    if not source_root.startswith("/") or "\\" in source_root:
        raise ValueError("source_root must be an absolute POSIX capture path")
    root = posixpath.normpath(source_root)
    headers = tuple(posixpath.normpath(p) for p in trusted_header_roots)
    if any(not p.startswith("/") or "\\" in p for p in trusted_header_roots):
        raise ValueError("header roots must be absolute POSIX capture paths")
    try:
        data = loads_bounded(captured, max_bytes=limits.max_bytes)
    except (ValueError, RecursionError, UnicodeError):
        return CompilationPlans((), ("invalid-or-over-budget-database",))
    if not isinstance(data, list):
        return CompilationPlans((), ("database-not-array",))
    plans = []
    for index, entry in enumerate(data[:limits.max_entries]):
        source = directory = compiler = None
        context: list[tuple[str, str]] = []
        issues: list[str] = []
        refused = False
        try:
            if not isinstance(entry, dict):
                raise ValueError("entry-not-object")
            if not isinstance(entry.get("directory"), str) or not isinstance(entry.get("file"), str):
                raise ValueError("missing-source-or-directory")
            directory = _path(entry["directory"], root, (root,))
            source = _path(entry["file"], directory, (root,))
            if "arguments" in entry:
                tokens = entry["arguments"]
                if not isinstance(tokens, list) or not all(isinstance(t, str) for t in tokens):
                    raise ValueError("invalid-arguments")
            elif isinstance(entry.get("command"), str):
                tokens = shlex.split(entry["command"], posix=True)
            else:
                raise ValueError("missing-arguments")
            if not tokens or len(tokens) > limits.max_tokens:
                raise ValueError("argument-budget-or-empty")
            if any(len(t) > limits.max_token_chars or any(ord(c) < 32 for c in t) for t in tokens):
                raise ValueError("invalid-or-over-budget-token")
            compiler = tokens[0]
            if not compiler or compiler.startswith(("-", "@")):
                raise ValueError("invalid-compiler-token")
            i = 1
            while i < len(tokens):
                token = tokens[i]
                i += 1
                if token.startswith("@") or token in (";", "&&", "||", "|", "&", ">", "<") or token.startswith(_DANGEROUS):
                    raise ValueError("forbidden-driver-control")
                if token == "-c":
                    continue
                if token == "-o":
                    if i >= len(tokens):
                        raise ValueError("missing-output-operand")
                    i += 1
                    issues.append("output-destination-not-admitted")
                    continue
                option = next((o for o in (*_PATH_OPTIONS, *_VALUE_OPTIONS) if token == o or token.startswith(o + "=") or (o in ("-I", "-D", "-U") and token.startswith(o))), None)
                if option:
                    value = token[len(option):]
                    if option in _PATH_OPTIONS and value.startswith("=") and option != "--sysroot":
                        raise ValueError("unsupported-sysroot-relative-path")
                    value = value.removeprefix("=")
                    if token == option:
                        if i >= len(tokens):
                            raise ValueError("missing-option-operand")
                        value = tokens[i]
                        i += 1
                    if not value:
                        raise ValueError("empty-option-operand")
                    if option in _PATH_OPTIONS:
                        value = _path(value, directory, (root, *headers))
                    elif option == "-D" and not _MACRO.fullmatch(value):
                        raise ValueError("unsupported-macro")
                    elif option == "-U" and not _UNDEF.fullmatch(value):
                        raise ValueError("unsupported-undefine")
                    elif option == "-x" and value not in ("c", "c++", "objective-c", "objective-c++"):
                        issues.append("unsupported-language")
                    context.append((option, value))
                elif token.startswith("-"):
                    issues.append("unsupported-option:" + token[:80])
                elif _path(token, directory, (root,)) != source:
                    raise ValueError("unexpected-positional-input-or-wrapper")
        except ValueError as exc:
            refused = True
            issues.append(str(exc)[:120])
        status = "refused" if refused else "partial" if issues else "admitted-data"
        identity = hashlib.sha256(dumps_canonical([source, directory, context, source_snapshot_id, tool_identity, status, issues]).encode()).hexdigest()
        plans.append(CompilationPlan(index, source, directory, compiler, tuple(context), status, tuple(issues), identity, source_snapshot_id, tool_identity))
    omitted = max(0, len(data) - limits.max_entries)
    return CompilationPlans(tuple(plans), ("entry-budget-exceeded",) if omitted else (), omitted)
