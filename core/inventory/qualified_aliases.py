"""Bounded lexical C++/C# alias observations and candidate expansion.

These facts do not prove declaration availability, overload selection or build
coverage. Callers must authenticate the captured tree and call kind, retain
ordinary source/receiver guards, and keep every expansion uncertain.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, Collection, Mapping, Sequence


@dataclass(frozen=True, slots=True)
class QualifiedAliasLimits:
    aliases_per_scope: int = 128
    scopes: int = 16384
    aliases: int = 4096
    binding_names: int = 65536
    ancestry: int = 128
    chain: int = 16
    name_chars: int = 256
    target_chars: int = 1024
    segments: int = 32


_DEFAULT_LIMITS = QualifiedAliasLimits()
_SPACE = re.compile(r"\s+")
_LANGUAGES = frozenset({"cpp", "csharp"})


def _limits_valid(limits: QualifiedAliasLimits) -> bool:
    return all(type(getattr(limits, name)) is int
               and 0 < getattr(limits, name) <= getattr(_DEFAULT_LIMITS, name)
               for name in QualifiedAliasLimits.__dataclass_fields__)


def _language(language: str) -> str:
    return "csharp" if language == "c_sharp" else language


def _identifier(value: object, limits: QualifiedAliasLimits) -> bool:
    return isinstance(value, str) and len(value) <= limits.name_chars and value.isidentifier()


def _path(raw: str, language: str, limits: QualifiedAliasLimits
          ) -> tuple[tuple[str, ...], bool] | None:
    # The parser has already authenticated syntax; whitespace is permitted
    # around qualification punctuation but comments/complex types refuse.
    if len(raw) > limits.target_chars * 4:
        return None
    text = _SPACE.sub("", raw)
    absolute = text.startswith("::") if language == "cpp" else text.startswith("global::")
    if absolute:
        text = text[2:] if language == "cpp" else text[8:]
    if language == "csharp" and "::" in text:
        return None  # extern aliases require a separately captured environment
    text = text.replace("::", ".") if language == "cpp" else text
    parts = tuple(text.split("."))
    if (not text or len(text) > limits.target_chars or len(parts) > limits.segments
            or any(not _identifier(part, limits) for part in parts)):
        return None
    return parts, absolute


def capture_qualified_alias(
    node: Any, language: str, scope: dict, *, identity_valid: bool,
    limits: QualifiedAliasLimits = _DEFAULT_LIMITS,
) -> bool:
    """Capture one authenticated explicit alias; return whether it was handled.

    ``namespace_alias_definition`` and alias ``using_directive`` are the only
    admitted producers. Unsupported explicit aliases refuse the whole lexical
    map; ordinary using/import directives remain the caller's lookup loss.
    """
    language = _language(language)
    if language not in _LANGUAGES:
        return False
    if language == "cpp":
        if node.type != "namespace_alias_definition":
            return False
    elif node.type != "using_directive" or not any(child.type == "=" for child in node.children):
        return False
    imports = scope.setdefault("imports", {})
    if not isinstance(imports, dict):
        scope["imports"] = {"qualified_aliases_refused": True}
        return True
    if imports.get("qualified_aliases_refused"):
        return True

    def refuse() -> bool:
        imports.pop("qualified_aliases", None)
        imports["qualified_aliases_refused"] = True
        return True

    if (not _limits_valid(limits) or identity_valid is not True
            or scope.get("identity_complete") is not True
            or scope.get("kind") not in ("file", "namespace") or node.has_error):
        return refuse()
    name_node = node.child_by_field_name("name")
    children = node.named_children
    targets = [child for child in children if child != name_node]
    allowed = ({"namespace_identifier", "nested_namespace_specifier"} if language == "cpp"
               else {"identifier", "qualified_name", "alias_qualified_name"})
    if (name_node is None or len(targets) != 1 or targets[0].type not in allowed
            or any(child.type in ("global", "static", "unsafe") for child in node.children)):
        return refuse()
    try:
        name_bytes, target_bytes = name_node.text, targets[0].text
        if len(name_bytes) > limits.name_chars * 4 or len(target_bytes) > limits.target_chars * 4:
            return refuse()
        name = name_bytes.decode("utf-8")
        parsed = _path(target_bytes.decode("utf-8"), language, limits)
    except (AttributeError, UnicodeError, TypeError):
        return refuse()
    aliases = imports.get("qualified_aliases", {})
    if (not _identifier(name, limits) or parsed is None or not isinstance(aliases, dict)
            or len(aliases) >= limits.aliases_per_scope or name in aliases):
        return refuse()
    parts, absolute = parsed
    imports.setdefault("qualified_aliases", {})[name] = {
        "target": ".".join(parts), "absolute": absolute,
        "end_byte": node.end_byte, "lang": language,
    }
    return True


@dataclass(frozen=True, slots=True)
class _Alias:
    name: str
    target: tuple[str, ...]
    absolute: bool
    end_byte: int
    scope_id: str


@dataclass(frozen=True, slots=True)
class _Scope:
    id: str
    parent: str | None
    kind: str
    segments: tuple[str, ...]
    start_byte: int
    end_byte: int
    identity: bool
    bindings: frozenset[str]
    aliases: Mapping[str, _Alias]
    refused: bool


@dataclass(frozen=True, slots=True)
class QualifiedAliasIndex:
    """Run-owned copied facts; never a persisted name-resolution authority."""
    language: str
    losses: tuple[str, ...] = ()
    _scopes: Mapping[str, _Scope] = field(default_factory=dict, repr=False)
    _cpp_aliases: Mapping[tuple[tuple[str, ...], str], tuple[_Alias, ...]] = field(default_factory=dict, repr=False)
    _cpp_refused: frozenset[tuple[str, ...]] = field(default_factory=frozenset, repr=False)
    _limits: QualifiedAliasLimits = field(default=_DEFAULT_LIMITS, repr=False)


def _fact(name: object, raw: object, scope: dict, language: str,
          limits: QualifiedAliasLimits) -> _Alias | None:
    if (not isinstance(name, str) or not _identifier(name, limits) or not isinstance(raw, dict)
            or set(raw) != {"target", "absolute", "end_byte", "lang"}
            or raw.get("lang") != language or type(raw.get("absolute")) is not bool):
        return None
    target = raw.get("target")
    end = raw.get("end_byte")
    start, stop = scope.get("start_byte"), scope.get("end_byte")
    if (not isinstance(target, str) or len(target) > limits.target_chars
            or type(end) is not int or type(start) is not int or type(stop) is not int
            or not 0 <= start <= end <= stop):
        return None
    parts = tuple(target.split("."))
    if not parts or len(parts) > limits.segments or any(not _identifier(part, limits) for part in parts):
        return None
    return _Alias(name, parts, raw["absolute"], end, scope["id"])


def build_alias_index(
    scopes: Mapping[str, dict] | Sequence[dict], language: str, *,
    limits: QualifiedAliasLimits = _DEFAULT_LIMITS,
) -> QualifiedAliasIndex:
    """Validate/index one file once, including C++ namespace reopenings.

    Global budget refusal produces an empty index. A malformed lexical map
    refuses that map rather than retaining a potentially misleading prefix.
    """
    language = _language(language)
    if language not in _LANGUAGES or not _limits_valid(limits):
        return QualifiedAliasIndex(language, ("alias-index-invalid-input",))
    if not isinstance(scopes, (dict, list, tuple)) or len(scopes) > limits.scopes:
        return QualifiedAliasIndex(language, ("alias-index-scope-limit",), _limits=limits)
    values = scopes.values() if isinstance(scopes, dict) else scopes
    result: dict[str, _Scope] = {}
    grouped: dict[tuple[tuple[str, ...], str], list[_Alias]] = {}
    group_counts: dict[tuple[str, ...], int] = {}
    group_refused: set[tuple[str, ...]] = set()
    aliases_seen = bindings_seen = 0
    for raw in values:
        if not isinstance(raw, dict):
            return QualifiedAliasIndex(language, ("alias-index-malformed-scope",), _limits=limits)
        scope_id, parent, kind, segments = raw.get("id"), raw.get("parent_id"), raw.get("kind"), raw.get("segments")
        bindings = raw.get("value_bindings", [])
        start, stop = raw.get("start_byte"), raw.get("end_byte")
        if (type(start) is not int or type(stop) is not int or not 0 <= start <= stop
                or not isinstance(scope_id, str) or not scope_id or len(scope_id) > 256 or scope_id in result
                or (parent is not None and (not isinstance(parent, str) or len(parent) > 256))
                or not isinstance(kind, str) or len(kind) > 64
                or not isinstance(segments, list) or len(segments) > limits.segments
                or any(not isinstance(part, str) or len(part) > limits.name_chars for part in segments)
                or not isinstance(bindings, list) or any(not _identifier(name, limits) for name in bindings)):
            return QualifiedAliasIndex(language, ("alias-index-malformed-scope",), _limits=limits)
        bindings_seen += len(bindings)
        if bindings_seen > limits.binding_names:
            return QualifiedAliasIndex(language, ("alias-index-binding-limit",), _limits=limits)
        imports = raw.get("imports") or {}
        refused = not isinstance(imports, dict) or raw.get("identity_complete") is not True
        facts: dict[str, _Alias] = {}
        if isinstance(imports, dict):
            refused |= bool(imports.get("qualified_aliases_refused"))
            aliases = imports.get("qualified_aliases") or {}
            if not isinstance(aliases, dict) or len(aliases) > limits.aliases_per_scope:
                refused = True
            else:
                aliases_seen += len(aliases)
                if aliases_seen > limits.aliases:
                    return QualifiedAliasIndex(language, ("alias-index-entry-limit",), _limits=limits)
                for name, value in aliases.items():
                    fact = _fact(name, value, raw, language, limits)
                    if fact is None or kind not in ("file", "namespace"):
                        refused = True
                        break
                    facts[fact.name] = fact
        if refused:
            facts.clear()
        record = _Scope(scope_id, parent, kind, tuple(segments), start, stop,
                        raw.get("identity_complete") is True, frozenset(bindings), facts, refused)
        result[scope_id] = record
        if language == "cpp" and kind == "namespace":
            group_counts[record.segments] = group_counts.get(record.segments, 0) + len(facts)
            if refused or group_counts[record.segments] > limits.aliases_per_scope:
                group_refused.add(record.segments)
            for name, fact in facts.items():
                grouped.setdefault((record.segments, name), []).append(fact)
    if any(scope.parent is not None and scope.parent not in result for scope in result.values()):
        return QualifiedAliasIndex(language, ("alias-index-missing-parent",), _limits=limits)
    roots = [scope for scope in result.values() if scope.parent is None]
    if len(roots) != 1 or roots[0].kind != "file" or any(
            scope.kind == "file" and scope.parent is not None for scope in result.values()):
        return QualifiedAliasIndex(language, ("alias-index-invalid-root",), _limits=limits)
    if any(not result[scope.parent].start_byte <= scope.start_byte <= scope.end_byte <= result[scope.parent].end_byte
           for scope in result.values() if scope.parent is not None):
        return QualifiedAliasIndex(language, ("alias-index-invalid-extent",), _limits=limits)
    return QualifiedAliasIndex(language, (), result,
                               {key: tuple(value) for key, value in grouped.items()},
                               frozenset(group_refused), limits)


def _lookup(index: QualifiedAliasIndex, scope_id: str, name: str, before: int
            ) -> tuple[_Alias | None, bool]:
    """Return a fact or a refusal bit; absence alone may search an ancestor."""
    seen: set[str] = set()
    current = index._scopes.get(scope_id)
    for _ in range(index._limits.ancestry):
        if current is None:
            return None, False
        if current.id in seen or not current.identity or name in current.bindings:
            return None, True
        seen.add(current.id)
        if current.refused:
            return None, True
        if index.language == "cpp" and current.kind == "namespace":
            if current.segments in index._cpp_refused:
                return None, True
            candidates = [fact for fact in index._cpp_aliases.get((current.segments, name), ())
                          if fact.end_byte <= before]
            if len(candidates) > 1:
                return None, True
            if candidates:
                return candidates[0], False
        else:
            fact = current.aliases.get(name)
            if fact is not None and fact.end_byte <= before:
                return fact, False
        current = index._scopes.get(current.parent) if current.parent is not None else None
    return None, True


def _ancestors(index: QualifiedAliasIndex, scope_id: str) -> tuple[_Scope, ...] | None:
    result: list[_Scope] = []
    seen: set[str] = set()
    current = index._scopes.get(scope_id)
    for _ in range(index._limits.ancestry):
        if current is None:
            return tuple(result)
        if current.id in seen or not current.identity:
            return None
        seen.add(current.id)
        result.append(current)
        current = index._scopes.get(current.parent) if current.parent is not None else None
    return None


def _qualify(index: QualifiedAliasIndex, fact: _Alias,
             scope_names: Collection[tuple[str, str]]) -> tuple[str, ...] | None:
    ancestors = _ancestors(index, fact.scope_id)
    if ancestors is None:
        return None
    prefixes = [()] if fact.absolute else [scope.segments for scope in ancestors
                                           if scope.kind in ("file", "namespace")]
    for prefix in prefixes:
        # A known nearer namespace/type head stops lexical search, including
        # when its requested descendant is not available in the inventory.
        head = ".".join((*prefix, fact.target[0]))
        if (index.language, head) in scope_names:
            return (*prefix, *fact.target)
    return None


def resolve_qualified_alias(
    index: QualifiedAliasIndex, chain: Sequence[str], *, scope_id: str,
    call_start: int, scope_names: Collection[tuple[str, str]],
) -> str | None:
    """Expand an explicit qualified head into one uncertain physical suffix.

    The caller must enforce the actual qualified-call kind and reject absolute
    call heads, receivers, parse/grammar mismatch and availability promotion.
    C# peer using aliases are never recursively consulted on an alias RHS.
    """
    limits = index._limits
    if (index.losses or index.language not in _LANGUAGES or type(call_start) is not int
            or call_start < 0 or not isinstance(chain, (list, tuple))
            or not 2 <= len(chain) <= limits.segments
            or any(not _identifier(part, limits) for part in chain)
            or len(".".join(chain)) > limits.target_chars):
        return None
    call_scope = index._scopes.get(scope_id)
    if call_scope is None or not call_scope.start_byte <= call_start < call_scope.end_byte:
        return None
    fact, refused = _lookup(index, scope_id, chain[0], call_start)
    if refused or fact is None:
        return None
    suffix = tuple(chain[1:])
    visited: set[tuple[str, str]] = set()
    for _ in range(limits.chain):
        key = fact.scope_id, fact.name
        if key in visited:
            return None
        visited.add(key)
        if index.language == "cpp":
            lookup_scope = fact.scope_id
            if fact.absolute:
                ancestors = _ancestors(index, fact.scope_id)
                if not ancestors or ancestors[-1].kind != "file":
                    return None
                lookup_scope = ancestors[-1].id
            next_fact, blocked = _lookup(index, lookup_scope, fact.target[0], fact.end_byte)
            if blocked:
                return None
            if next_fact is not None:
                suffix = (*fact.target[1:], *suffix)
                if len(suffix) >= limits.segments or len(".".join(suffix)) > limits.target_chars:
                    return None
                fact = next_fact
                continue
        qualified = _qualify(index, fact, scope_names)
        if qualified is None:
            return None
        parts = (*qualified, *suffix)
        text = ".".join(parts)
        return text if len(parts) <= limits.segments and len(text) <= limits.target_chars else None
    return None
