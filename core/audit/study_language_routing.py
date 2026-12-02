"""Pure study-dispatch hints from an already captured source inventory.

Routing does not authenticate source bytes or grant resolver authority. The
study material pipeline must still capture and bind the actual definitions.
"""
from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
from typing import Iterable

from core.concepts.lang_resolve import STUDY_LANGUAGES, language_for_path
from core.inventory.languages import detect_language


_MAX_ROUTING_RECORDS = 100_000
_SUPPORTED = STUDY_LANGUAGES | {"c", "cpp"}


def _root(value: object) -> PurePosixPath | None:
    if not isinstance(value, (str, Path)) or not str(value):
        return None
    text = os.fspath(value)
    if any(ord(char) < 32 for char in text) or "\\" in text:
        return None
    # abspath is lexical: no target-file lookup, resolve or source read.
    return PurePosixPath(os.path.abspath(text))


def _relative(value: object, root: PurePosixPath | None) -> str | None:
    if not isinstance(value, (str, Path)) or not str(value):
        return None
    text = os.fspath(value)
    if (any(ord(char) < 32 for char in text) or "\\" in text or ":" in text
            or ".." in PurePosixPath(text).parts):
        return None
    path = PurePosixPath(text)
    if path.is_absolute():
        if root is None:
            return None
        try:
            relative = path.relative_to(root)
        except ValueError:
            return None
        # A single-file inventory names that file as its target root. This
        # lexical alias only selects a resolver; material binding still has
        # to establish that it is an actual source file.
        path = relative if relative.parts else PurePosixPath(path.name)
    return path.as_posix() if path.parts else None


class InventoryStudyRouting:
    """Bounded lexical path index; metadata remains a routing hint only.

    Cross-root inventories and conflicting path records cannot enable an
    extensionless source. Existing filename routes remain available when no
    matching inventory record supplies a hint.
    """

    def __init__(self, checklist: object, *, source_root: object):
        self._root = _root(source_root)
        self._languages: dict[str, str | None] = {}
        if (not isinstance(checklist, dict) or self._root is None
                or _root(checklist.get("target_path")) != self._root):
            return
        records = checklist.get("files")
        if not isinstance(records, list) or len(records) > _MAX_ROUTING_RECORDS:
            return
        identities: dict[str, tuple[object, object]] = {}
        for record in records:
            if not isinstance(record, dict):
                continue
            key = _relative(record.get("path"), self._root)
            if key is None:
                continue
            language = record.get("language")
            known = detect_language(key)
            # Keep the existing supported language set. Refinement of a C
            # header or .inc fragment is a valid captured-inventory hint.
            if (not isinstance(language, str) or language not in _SUPPORTED
                    or known is not None and known not in _SUPPORTED | {"inc"}
                    or known in _SUPPORTED and language != known
                    and not {known, language} <= {"c", "cpp"}):
                language = None
            identity = (language, record.get("sha256"))
            if key in identities and identities[key] != identity:
                self._languages[key] = None
            elif key not in identities:
                identities[key] = identity
                self._languages[key] = language

    def language_for_file(self, path: object) -> str | None:
        key = _relative(path, self._root)
        if key is None:
            return None
        if key in self._languages:
            return self._languages[key]
        return language_for_path(key, include_c=True)


def has_inventory_study_sources(
    paths: Iterable[object], checklist: object, *, source_root: object,
) -> bool:
    """Whether startup has a filename route or an exact inventory hint."""
    routing = InventoryStudyRouting(checklist, source_root=source_root)
    return any(routing.language_for_file(path) is not None for path in paths)
