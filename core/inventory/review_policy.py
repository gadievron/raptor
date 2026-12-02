"""Default review kinds and grammar-derived declaration roles.

Layouts, aliases and contracts are review units; method-only class shells
remain opt-in. Legacy Rust type items retain their existing default until
an inventory rebuild supplies explicit roles.
"""

from core.inventory.languages import detect_language

FUNCTION_KINDS = frozenset({"function", "method", ""})
DEFAULT_EXTRA_KINDS = frozenset({"top_level", "macro", "global"})
DEFAULT_REVIEWABLE_KINDS = FUNCTION_KINDS | DEFAULT_EXTRA_KINDS


def _default_extra_kinds(language: str = "", file_path: str = "") -> frozenset[str]:
    """Use measured language, falling back to the path for old checklists."""
    language = language.lower() if isinstance(language, str) else ""
    if not language and isinstance(file_path, str):
        language = detect_language(file_path) or ""
    return DEFAULT_EXTRA_KINDS | {"class"} if language == "rust" else DEFAULT_EXTRA_KINDS


DEFAULT_DECLARATION_ROLES = frozenset({"layout", "alias", "contract"})


def reviewable_kinds(include_kinds=None, *, language="", file_path="", item=None):
    """Resolve explicit kind overrides and additive, grammar-derived type roles."""
    extras = _default_extra_kinds(language, file_path)
    role = item.get("declaration_role") if isinstance(item, dict) else None
    if role == "container":
        extras = extras - {"class"}
    if isinstance(role, str) and role in DEFAULT_DECLARATION_ROLES:
        extras = extras | {"class"}
    if not include_kinds:
        return FUNCTION_KINDS | extras
    if include_kinds == {"none"}:
        return FUNCTION_KINDS
    included = {k for k in include_kinds if k and not k.startswith("-") and k != "none"}
    excluded = {k[1:] for k in include_kinds if k.startswith("-")}
    return frozenset((FUNCTION_KINDS | (included or extras)) - excluded)


def item_is_reviewable(item, include_kinds=None, *, language="", file_path=""):
    return item.get("kind", "") in reviewable_kinds(
        include_kinds, language=language, file_path=file_path, item=item)
