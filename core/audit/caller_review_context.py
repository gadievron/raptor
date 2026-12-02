"""Bounded related-code packets for a subsequent caller-context review.

Requests and packets carry source provenance. They do not establish a call
relationship, exhaustive caller coverage, or confirmation/refutation authority.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal, cast
from uuid import uuid4

from core.source import read_contained

from .knowledge_requests import KnowledgeOrigin
from .refutation_source import MAX_SOURCE_BYTES, SourceIdentity, capture_source_identity

_MAX_REQUESTS = 4
_MAX_BODY_CHARS = 16_000


@dataclass(frozen=True)
class CallerContextRequest:
    request_id: str
    origin: KnowledgeOrigin
    caller_file: str
    caller_function: str
    caller_line: int
    reason: str
    caller_address: int | None = None


@dataclass(frozen=True)
class CallerContextRejection:
    index: int | None
    reason: str
    count: int = 1


@dataclass(frozen=True)
class CallerContextBatch:
    accepted: tuple[CallerContextRequest, ...]
    rejected: tuple[CallerContextRejection, ...]


@dataclass(frozen=True)
class CallerContextMaterial:
    file: str
    function: str
    line_start: int
    line_end: int
    source_identity: SourceIdentity
    source: str
    truncated: bool


@dataclass(frozen=True)
class CallerContextAnswer:
    request_id: str
    origin: KnowledgeOrigin
    material: CallerContextMaterial | None
    status: Literal['ready', 'partial', 'unavailable', 'ambiguous', 'deferred']
    reason: str
    # Private immutable observation; public navigation excludes root/hash/version.
    location_hint: tuple | None = None


def _bounded_request_text(row: dict, field: str, limit: int) -> str | None:
    value = row.get(field)
    if not isinstance(value, str) or len(value) > limit or not value.strip():
        return None
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return value.strip()


def register_caller_context_requests(review: object, origin: KnowledgeOrigin) -> CallerContextBatch:
    """Register separate review requests; model identities are never adopted."""
    if not isinstance(review, dict):
        return CallerContextBatch((), ())
    rows = review.get('caller_context_requests', [])
    if not isinstance(rows, list):
        return CallerContextBatch((), (CallerContextRejection(None, 'expected_array'),))
    accepted = []
    rejected = []
    seen = set()
    if len(rows) > _MAX_REQUESTS:
        rejected.append(CallerContextRejection(None, 'request_limit', len(rows) - _MAX_REQUESTS))
    for index, row in enumerate(rows[:_MAX_REQUESTS]):
        if not isinstance(row, dict):
            rejected.append(CallerContextRejection(index, 'expected_object'))
            continue
        file = _bounded_request_text(row, 'file', 512)
        function = _bounded_request_text(row, 'function', 256)
        reason = _bounded_request_text(row, 'reason', 1000)
        from .binary_review_scope import BinaryKnowledgeOrigin

        addressed_binary = isinstance(origin, BinaryKnowledgeOrigin) and row.get('address') is not None
        address = row.get('address') if addressed_binary else None
        line = row.get('line_start', 0 if addressed_binary else None)
        invalid_location = ((type(address) is not int or not 0 <= address < 2 ** 64
                             or file != origin.file or type(line) is not int or line != 0)
                            if addressed_binary else type(line) is not int or line < 1)
        if (file is None or function is None or reason is None
                or any(c in file or c in function for c in ('\0', '\n', '\r'))
                or invalid_location):
            rejected.append(CallerContextRejection(index, 'invalid_request_fields'))
            continue
        signature = file, function, line, address, reason
        if signature in seen:
            rejected.append(CallerContextRejection(index, 'duplicate_request'))
            continue
        seen.add(signature)
        accepted.append(CallerContextRequest(uuid4().hex, origin, file, function, cast(int, line), reason, address))
    return CallerContextBatch(tuple(accepted), tuple(rejected))


def _answer(request: CallerContextRequest, reason: str, *, ambiguous: bool = False,
            deferred: bool = False) -> CallerContextAnswer:
    return CallerContextAnswer(request.request_id, request.origin, None,
                               'ambiguous' if ambiguous else 'deferred' if deferred else 'unavailable', reason)


def _matching_spans(request: CallerContextRequest, inventory: object) -> list[tuple[int, int] | None]:
    matches: list[tuple[int, int] | None] = []
    if not isinstance(inventory, dict) or not isinstance(inventory.get('files'), list):
        return matches
    for file in inventory['files']:
        if not isinstance(file, dict) or file.get('path') != request.caller_file:
            continue
        rows = file.get('items', file.get('functions', []))
        if not isinstance(rows, list):
            continue
        for row in rows:
            wanted = request.caller_function.replace('::', '.')
            qualified = row.get('qualified_name') if isinstance(row, dict) else None
            matches_name = (isinstance(row, dict) and (row.get('name') == request.caller_function
                            or (row.get('definition_id') and isinstance(qualified, str)
                                and (qualified == wanted or qualified.endswith('.' + wanted)))))
            if (not matches_name or row.get('kind') not in (None, 'function', 'method')):
                continue
            lo, hi = row.get('line_start'), row.get('line_end')
            if type(lo) is not int or lo != request.caller_line:
                continue
            matches.append((lo, hi) if type(hi) is int and hi >= lo else None)
    return matches


def _definition_reason(file: str, function: str, lo: int, hi: int, text: str) -> str:
    """Match current parser output, without treating stale inventory as scope."""
    import ast
    import warnings

    from collections.abc import Sequence
    from core.inventory.extractors import CodeItem, PythonExtractor, TreeSitterExtractor
    from core.inventory.languages import detect_language, detect_language_from_text, refine_language

    definitions: Sequence[CodeItem]
    # Match inventory routing from the same immutable source snapshot.
    language = detect_language(file)
    if language is None:
        language = detect_language_from_text(text, allow_shebang=not Path(file).suffix)
    language = refine_language(language, file, text)
    if language is None:
        return 'caller_definition_parser_unavailable'
    try:
        # The general extract_functions adapter silently falls back to regex.
        # That fallback cannot establish this exact current-definition gate.
        if language == 'python':
            # PythonExtractor itself has a regex fallback after SyntaxError.
            # Establish that the immutable input parses before using its walk.
            # Python accepts a UTF-8 signature at the start of source bytes.
            # Normalise only the parser view; identities and material retain it.
            python_text = text.removeprefix('\ufeff')
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', SyntaxWarning)
                ast.parse(python_text)
            definitions = PythonExtractor().extract(file, python_text)
        else:
            tree_cache: dict = {}
            definitions = TreeSitterExtractor(language).extract(file, text, _tree_cache=tree_cache)
            tree = tree_cache.get('tree')
            if tree is None or tree.root_node.has_error:
                return 'caller_definition_parse_incomplete'
    except Exception:
        return 'caller_definition_parser_unavailable'
    wanted = function.replace('::', '.')
    matching = [item for item in definitions
                if item.kind == 'function' and item.line_start == lo
                and (item.name == function or (item.definition_id and item.qualified_name
                     and (item.qualified_name == wanted or item.qualified_name.endswith('.' + wanted))))]
    if len(matching) > 1:
        return 'ambiguous_current_caller_definition'
    if len(matching) != 1 or matching[0].line_end != hi:
        return 'caller_definition_changed'
    return ''


def _origin_reason(origin: KnowledgeOrigin, root: Path) -> str:
    if not isinstance(origin, KnowledgeOrigin) or not isinstance(origin.file, str):
        return 'origin_source_unavailable'
    if origin.file.startswith('binary:'):
        return 'binary_context_binding_unavailable'
    if origin.source_identity is None:
        return 'origin_source_unavailable'
    if (type(origin.line_start) is not int or type(origin.line_end) is not int
            or origin.line_start < 1 or origin.line_end < origin.line_start):
        return 'origin_span_unavailable'
    if capture_source_identity(root, origin.file) != origin.source_identity:
        return 'origin_source_changed'
    return ''


_MAX_HINT_SOURCE_BYTES = 128 * 1024
_MAX_HINT_INVENTORY_ROWS = 4096


def _hint_snapshot(root: Path, file: str) -> tuple[str, str, tuple[int, ...]] | None:
    """One confined caller snapshot; refuse oversize before reading any bytes."""
    import hashlib
    import os

    from core.paths import confine
    from core.source import open_regular_beneath
    from core.source.streams import preserving_stream_error

    path = confine(root, file)
    if path is None:
        return None
    try:
        base = root.resolve()
        stream = open_regular_beneath(base, path.relative_to(base), 'rb')
        if stream is None:
            return None
        with preserving_stream_error(stream):
            before = os.fstat(stream.fileno())
            if not 0 <= before.st_size <= _MAX_HINT_SOURCE_BYTES:
                return None
            data = stream.read(before.st_size + 1)
            after = os.fstat(stream.fileno())
        first = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        last = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        if len(data) != before.st_size or first != last:
            return None
        return data.decode('utf-8'), hashlib.sha256(data).hexdigest(), last
    except (OSError, ValueError, RuntimeError):
        return None


def _python_hint_name(text: str, name: str, lo: int, hi: int,
                      requested: str) -> str | None:
    import ast
    import warnings

    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', SyntaxWarning)
            tree = ast.parse(text.removeprefix('\ufeff'))
    except (SyntaxError, ValueError, RecursionError):
        return None
    found: list[tuple[str, int, int | None]] = []
    wanted = requested.replace('::', '.')
    qualified_request = '.' in wanted

    def walk(node: ast.AST, scope: tuple[str, ...]) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                qualified = (*scope, child.name)
                actual = '.'.join(qualified)
                if (isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                        and ((qualified_request and actual == wanted)
                             or (not qualified_request and child.name == wanted))):
                    found.append((actual, child.lineno, child.end_lineno))
                walk(child, qualified)
            else:
                walk(child, scope)
    try:
        walk(tree, ())
    except RecursionError:
        return None
    if len(found) != 1 or found[0][1:] != (lo, hi) or len(found[0][0]) > 256:
        return None
    # The display spelling and the normal resolver's accepted name differ for
    # methods; the chosen AST occurrence must still have that exact leaf name.
    return found[0][0] if found[0][0].split('.')[-1] == name else None


def _caller_location_hint(request: CallerContextRequest, root: Path,
                          inventory: object) -> tuple | None:
    """Navigation only: never resolve, register, admit or return source material."""
    from dataclasses import replace
    from core.inventory.languages import detect_language

    if (type(request) is not CallerContextRequest or type(request.caller_file) is not str
            or type(request.caller_function) is not str or type(request.caller_line) is not int
            or detect_language(request.caller_file) != 'python'
            or type(inventory) is not dict or any(type(key) is not str for key in inventory)):
        return None
    files = inventory.get('files')
    if type(files) is not list or len(files) > _MAX_HINT_INVENTORY_ROWS:
        return None
    matching_files = []
    for file in files:
        if (type(file) is not dict or len(file) > 64
                or any(type(key) is not str for key in file)
                or type(file.get('path')) is not str or file['path'] != request.caller_file):
            continue
        matching_files.append(file)
        if len(matching_files) > 1:
            return None
    if len(matching_files) != 1:
        return None
    matches: list[tuple[str, int, int]] = []
    for file in matching_files:
        rows = file.get('items', file.get('functions', []))
        if type(rows) is not list or len(rows) > _MAX_HINT_INVENTORY_ROWS:
            return None
        for row in rows:
            if type(row) is not dict or any(type(key) is not str for key in row):
                return None
            name, qualified = row.get('name'), row.get('qualified_name')
            wanted = request.caller_function.replace('::', '.')
            match = (type(name) is str and (name == request.caller_function
                     or type(row.get('definition_id')) is str and bool(row['definition_id'])
                     and type(qualified) is str and (qualified == wanted or qualified.endswith('.' + wanted))))
            kind = row.get('kind')
            if not match or (kind is not None and type(kind) is not str) or kind not in (None, 'function', 'method'):
                continue
            lo, hi = row.get('line_start'), row.get('line_end')
            if (type(lo) is not int or type(hi) is not int or not 1 <= lo <= hi
                    or type(name) is not str or not 0 < len(name) <= 256):
                return None
            matches.append((name, lo, hi))
    if len(matches) != 1:
        return None
    name, lo, hi = matches[0]
    if lo == request.caller_line:
        return None
    # This value is a lookup key only, never registered or dispatched as a request.
    if _matching_spans(replace(request, caller_function=name, caller_line=lo), inventory) != [(lo, hi)]:
        return None
    if _origin_reason(request.origin, root):
        return None
    before = _hint_snapshot(root, request.caller_file)
    if before is None:
        return None
    raw_text, digest, version = before
    text = raw_text.replace('\r\n', '\n')
    if '\r' in text or _definition_reason(request.caller_file, name, lo, hi, text):
        return None
    qualified = _python_hint_name(text, name, lo, hi, request.caller_function)
    if qualified is None or _hint_snapshot(root, request.caller_file) != before:
        return None
    if _origin_reason(request.origin, root):
        return None
    return (str(root.resolve()), request.caller_file, qualified, name, lo, hi, digest, version)



def caller_location_hint_data(request: CallerContextRequest, answer: CallerContextAnswer) -> dict | None:
    """Fresh display data only; private root/hash observations are not rendered."""
    import json

    if (type(request) is not CallerContextRequest or type(answer) is not CallerContextAnswer
            or answer.request_id != request.request_id or answer.origin != request.origin
            or answer.status != 'unavailable' or answer.reason != 'caller_span_unavailable'
            or answer.material is not None or type(request.request_id) is not str
            or not 0 < len(request.request_id) <= 128):
        return None
    hint = answer.location_hint
    if type(hint) is not tuple or len(hint) != 8:
        return None
    root, file, qualified, name, lo, hi, digest, version = hint
    if (any(type(value) is not str for value in (root, file, qualified, name, digest))
            or not 0 < len(root) <= 4096 or not 0 < len(file) <= 512
            or '\0' in root or '\0' in file
            or not 0 < len(qualified) <= 256 or not 0 < len(name) <= 256
            or file != request.caller_file or type(lo) is not int or type(hi) is not int
            or not 1 <= lo <= hi or lo == request.caller_line
            or type(version) is not tuple or len(version) != 5
            or any(type(value) is not int for value in version)):
        return None
    root_path = Path(root)
    if _origin_reason(request.origin, root_path):
        return None
    current = _hint_snapshot(root_path, file)
    if current is None or current[1] != digest or current[2] != version:
        return None
    text = current[0].replace('\r\n', '\n')
    if ('\r' in text or _definition_reason(file, name, lo, hi, text)
            or _python_hint_name(text, name, lo, hi, request.caller_function) != qualified
            or _hint_snapshot(root_path, file) != current
            or _origin_reason(request.origin, root_path)):
        return None
    data = {'kind': 'caller_location_correction', 'authority': False, 'file': file,
            'definition_qualified_name': qualified, 'line_start': lo, 'line_end': hi,
            'resubmit_function': name, 'requires_explicit_corrected_request': True,
            'relationship': 'unverified'}
    return data if len(json.dumps(data, ensure_ascii=True).encode()) <= 1024 else None


def resolve_caller_context(request: CallerContextRequest, root: Path,
                           inventory: object) -> CallerContextAnswer:
    """Resolve one current occurrence and bind both endpoint sources.

    Parser and inventory correspondence admits source for inspection. It does
    not certify a call relationship or establish that all callers were found.
    """
    root = Path(root)
    if (not isinstance(request.caller_file, str) or not isinstance(request.caller_function, str)
            or type(request.caller_line) is not int or request.caller_line < 1):
        return _answer(request, 'invalid_request_fields')
    if request.caller_file.startswith('binary:') or request.origin.file.startswith('binary:'):
        return _answer(request, 'binary_context_binding_unavailable', deferred=True)
    reason = _origin_reason(request.origin, root)
    if reason:
        return _answer(request, reason, deferred=True)
    spans = _matching_spans(request, inventory)
    if len(spans) > 1:
        return _answer(request, 'ambiguous_caller_occurrence', ambiguous=True)
    if not spans or spans[0] is None:
        try:
            hint = _caller_location_hint(request, root, inventory)
        except Exception:
            hint = None
        return CallerContextAnswer(request.request_id, request.origin, None,
                                   'unavailable', 'caller_span_unavailable', hint)
    lo, hi = spans[0]
    before = capture_source_identity(root, request.caller_file)
    if before is None:
        return _answer(request, 'caller_source_unavailable')
    text = read_contained(root, request.caller_file, max_chars=MAX_SOURCE_BYTES, newline='')
    if text is None:
        return _answer(request, 'caller_source_unavailable')
    # A universal-newline hash alone cannot resolve bare-CR inventory
    # coordinates. Refuse rather than quote a shifted function occurrence.
    text = text.replace('\r\n', '\n')
    if '\r' in text:
        return _answer(request, 'source_line_model_unavailable')
    reason = _definition_reason(request.caller_file, request.caller_function, lo, hi, text)
    if reason:
        return _answer(request, reason, ambiguous=reason.startswith('ambiguous_'))
    lines = text.split('\n')  # line-model: inventory coordinates use LF
    if lines and lines[-1] == '':
        lines.pop()
    if hi > len(lines):
        return _answer(request, 'caller_span_unavailable')
    body = '\n'.join(lines[lo - 1:hi])
    if not body.strip():
        return _answer(request, 'caller_source_unavailable')
    truncated = len(body) > _MAX_BODY_CHARS
    if truncated:
        boundary = body.rfind('\n', 0, _MAX_BODY_CHARS + 1)
        if boundary <= 0:
            return _answer(request, 'caller_line_exceeds_context_cap')
        body = body[:boundary]
    identity = capture_source_identity(root, request.caller_file, excerpt=body, line_start=lo)
    if identity is None or identity != before:
        return _answer(request, 'caller_source_changed', deferred=True)
    material = CallerContextMaterial(request.caller_file, request.caller_function, lo,
                                     lo + body.count('\n'), identity, body, truncated)
    answer = CallerContextAnswer(request.request_id, request.origin, material,
                                 'partial' if truncated else 'ready',
                                 'caller_body_truncated' if truncated else 'related_code_available')
    admitted, reason = validate_caller_context(answer, root)
    return answer if admitted else _answer(request, reason, deferred=True)


def validate_caller_context(answer: CallerContextAnswer, root: Path) -> tuple[bool, str]:
    """Recheck observed sources, without granting relationship or proof scope."""
    if not isinstance(answer, CallerContextAnswer) or answer.status not in ('ready', 'partial'):
        return False, 'context_unavailable'
    material = answer.material
    if (not isinstance(material, CallerContextMaterial)
            or not isinstance(material.file, str) or not isinstance(material.function, str)
            or not isinstance(material.source, str) or not material.source
            or len(material.source) > _MAX_BODY_CHARS
            or type(material.line_start) is not int or material.line_start < 1
            or type(material.line_end) is not int
            or material.line_end != material.line_start + material.source.count('\n')
            or type(material.truncated) is not bool
            or material.truncated != (answer.status == 'partial')):
        return False, 'invalid_context_material'
    root = Path(root)
    if material.file.startswith('binary:'):
        return False, 'binary_context_binding_unavailable'
    reason = _origin_reason(answer.origin, root)
    if reason:
        return False, reason
    text = read_contained(root, material.file, max_chars=MAX_SOURCE_BYTES, newline='')
    if text is None:
        return False, 'caller_source_changed'
    text = text.replace('\r\n', '\n')
    if '\r' in text:
        return False, 'source_line_model_unavailable'
    lines = text.split('\n')  # line-model: exact displayed LF coordinates
    if lines and lines[-1] == '':
        lines.pop()
    if (material.line_end > len(lines)
            or '\n'.join(lines[material.line_start - 1:material.line_end]) != material.source):
        return False, 'caller_excerpt_changed'
    observed = capture_source_identity(root, material.file, excerpt=material.source,
                                       line_start=material.line_start)
    if observed is None or observed != material.source_identity:
        return False, 'caller_source_changed'
    reason = _origin_reason(answer.origin, root)
    if reason:
        return False, reason
    if capture_source_identity(root, material.file) != observed:
        return False, 'caller_source_changed'
    return True, ''
