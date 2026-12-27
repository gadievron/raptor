"""Exact Go source-token identity checks; no target execution or normalization."""
from __future__ import annotations

import unicodedata
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:
    from tree_sitter import Node


def _letter_or_digit(char: str) -> bool:
    return char == "_" or unicodedata.category(char).startswith("L") or unicodedata.category(char) == "Nd"


def declaration_header_current(node: Node) -> bool:
    """Recovery in a body is permitted; recovery before parameters is not."""
    name = node.child_by_field_name("name")
    parameters = node.child_by_field_name("parameters")
    return (name is not None and parameters is not None
            and not name.is_missing and not parameters.is_missing
            and not any(child.start_byte < parameters.start_byte
                        and (child.has_error or child.is_missing)
                        for child in node.children))


def source_identifier(node: Node, source: bytes) -> str | None:
    """Read one original token, rejecting a recovered substring of a name."""
    start, end = node.start_byte, node.end_byte
    if node.is_missing or node.has_error or not 0 <= start < end <= len(source):
        return None
    raw = source[start:end]
    if node.text != raw:
        return None
    try:
        name = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if (not name or not (name[0] == "_" or unicodedata.category(name[0]).startswith("L"))
            or not all(_letter_or_digit(char) for char in name[1:])):
        return None
    # UTF-8 has at most four bytes per code point. Only neighbouring code
    # points are inspected; no per-token whole-file decode/copy is needed.
    before = source[max(0, start - 4):start].decode("utf-8", errors="ignore")[-1:]
    after = source[end:end + 4].decode("utf-8", errors="ignore")[:1]
    if before and _letter_or_digit(before) or after and _letter_or_digit(after):
        return None
    return name


# Additional physical identity helpers from the delivered Go-quality chain.
def _identifier_neighbour(char: str) -> bool:
    """Reject adjacency to identifier-like text, including invalid fragments.

    Go admits Unicode letters and decimal digits. Marks, other number forms
    and joiners are refused as well: parser recovery must not promote the
    ASCII part of an invalid combined spelling to a different call target.
    """
    return bool(char) and (char == '_' or char in ('\u200c', '\u200d')
                           or unicodedata.category(char)[0] in ('L', 'M', 'N'))


def _matches_source(node: Any, source: bytes) -> bool:
    if node is None or node.is_missing:
        return False
    start, end = node.start_byte, node.end_byte
    return (0 <= start < end <= len(source)
            and source[start:end] == node.text)


def go_token_name(node: Any, source: bytes) -> str | None:
    """Return one complete Go identifier from its exact captured byte span.

    Up to four bytes on each side suffice for the neighbouring Unicode code
    point; decoding only these slices keeps repeated token checks linear in
    the source size instead of decoding the source prefix for every node.
    """
    if not _matches_source(node, source) or node.has_error:
        return None
    try:
        name = source[node.start_byte:node.end_byte].decode('utf-8')
    except UnicodeDecodeError:
        return None
    # Lazy reuse avoids an eager extractors/call_graph import cycle and keeps
    # the existing Go keyword and Unicode-category policy authoritative.
    from core.inventory.extractors import GoExtractor
    if not GoExtractor._valid_identifier(name):
        return None
    before = source[max(0, node.start_byte - 4):node.start_byte].decode('utf-8', errors='ignore')[-1:]
    after = source[node.end_byte:node.end_byte + 4].decode('utf-8', errors='ignore')[:1]
    if _identifier_neighbour(before) or _identifier_neighbour(after):
        return None
    return name


def go_declaration_name(node: Any, source: bytes) -> str | None:
    """Return a named declaration only when its name/receiver header is sound.

    Errors in the body remain recoverable. Header recovery is different: a
    partial name or receiver can attribute the whole body to another symbol.
    """
    if not _matches_source(node, source):
        return None
    name = node.child_by_field_name('name')
    parameters = node.child_by_field_name('parameters')
    if name is None or parameters is None or parameters.is_missing:
        return None
    result = go_token_name(name, source)
    if result is None:
        return None
    for child in node.children:
        if child.start_byte < parameters.start_byte and (child.has_error or child.is_missing):
            return None
    receiver = node.child_by_field_name('receiver')
    if receiver is not None:
        pending = [receiver]
        while pending:
            part = pending.pop()
            if part.is_missing or part.has_error:
                return None
            if part.type in ('identifier', 'type_identifier', 'field_identifier', 'package_identifier'):
                if go_token_name(part, source) is None:
                    return None
            pending.extend(part.named_children)
    return result


def go_definition_id(node: Any, source_sha256: str) -> str:
    """Physical named declaration identity after header/source admission."""
    return _go_definition_id_for_extent(source_sha256, node.type, node.start_byte, node.end_byte)


def _go_definition_id_for_extent(source_sha256, node_type, start, end):
    """Existing identity algorithm over supplied extents; never recover geometry."""
    import hashlib
    from core.json import dumps_canonical
    return hashlib.sha256(dumps_canonical(
        [source_sha256, "go", node_type, start, end]).encode()).hexdigest()


def go_function_definition_matches_capture(row, source_sha256, source_bytes):
    """Validate already captured ordinary-function extent/ID consistency only.

    This is not a parser or live-source authenticator. The caller separately
    matches the independent inventory captured-file SHA. Old/malformed rows
    never gain an extent or a definition identity from the digest.
    """
    if (type(row) is not dict or type(source_sha256) is not str
            or len(source_sha256) != 64
            or any(c not in '0123456789abcdef' for c in source_sha256)
            or type(source_bytes) is not int or not 1 <= source_bytes <= 65536
            or row.get('kind') != 'function' or row.get('method') is not False):
        return False
    if any(type(row.get(key)) is not int for key in ('start_byte', 'end_byte', 'line_start', 'line_end')):
        return False
    start, end = row['start_byte'], row['end_byte']
    if (not 0 <= start < end <= source_bytes
            or not 1 <= row['line_start'] <= row['line_end'] <= source_bytes):
        return False
    return (type(row.get('id')) is str and row['id'] == _go_definition_id_for_extent(
        source_sha256, 'function_declaration', start, end))
