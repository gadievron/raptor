"""Owned one-shot Python data parser; never import or execute captured source.

This entry point is called only through the bounded sandbox adapter. Importing
this module does not install process limits or change import paths.
"""
from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
import sys
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from core.inventory.extractors import CodeItem

VERSION = 1
MAX_SOURCE_BYTES = 1024 * 1024
MAX_REPLY_BYTES = 1024 * 1024
MAX_REQUEST_BYTES = MAX_SOURCE_BYTES * 6 + 8192
MAX_NODES = 250_000
MAX_OBSERVATIONS = 4096
MAX_CPU_SECONDS = 4
MAX_ADDRESS_SPACE_BYTES = 512 * 1024 * 1024


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def decode_protocol_json(raw: bytes) -> Any:
    """Decode only a byte-bounded wire envelope, refusing duplicate keys."""
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate-protocol-key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)  # json-budget: caller-owned finite wire cap.


def _normalised(source: str) -> str:
    return source.replace("\r\n", "\n").replace("\r", "\n")


def _empty(request_id: str, raw: bytes, loss: str) -> dict[str, Any]:
    return {
        "version": VERSION, "request_id": request_id,
        "source_sha256": _digest(raw), "parsed_source_sha256": _digest(raw),
        "coordinate_transform": "identity", "backend": "none",
        "syntax_complete": False, "semantic_authority": False,
        "definitions": [], "handlers": [], "raises": [], "losses": [loss],
        "limits_enforced": {},
    }


def _enforce_limits(cpu_seconds: int, address_space_bytes: int) -> dict[str, int]:
    """Require hard CPU/AS limits; an unsupported platform is not admission."""
    if not sys.platform.startswith("linux"):
        raise OSError("hard-address-space-limit-unavailable")
    import resource

    observed = {}
    for key, resource_id, wanted in (
        ("cpu_seconds", resource.RLIMIT_CPU, cpu_seconds),
        ("address_space_bytes", resource.RLIMIT_AS, address_space_bytes),
    ):
        _, prior_hard = resource.getrlimit(resource_id)
        bound = wanted if prior_hard == resource.RLIM_INFINITY else min(wanted, prior_hard)
        if bound <= 0:
            raise OSError("hard-resource-limit-unavailable")
        resource.setrlimit(resource_id, (bound, bound))
        soft, hard = resource.getrlimit(resource_id)
        if soft <= 0 or hard <= 0 or soft > wanted or hard > wanted:
            raise OSError("hard-resource-limit-unavailable")
        observed[key] = int(hard)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    return observed


def _bounded_ast(tree: ast.AST) -> bool:
    pending = [tree]
    seen = 0
    while pending:
        node = pending.pop()
        seen += 1
        if seen > MAX_NODES:
            return False
        pending.extend(ast.iter_child_nodes(node))
    return True


def _raise_observations(tree: ast.AST) -> list[dict[str, Any]]:
    """Single iterative ownership walk; no AST unparse or evaluation."""
    pending = [(tree, "")]
    observations = []
    while pending:
        node, owner = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            owner = node.name
        if isinstance(node, ast.Raise):
            value = node.exc
            if isinstance(value, ast.Call):
                value = value.func
            parts: list[str] = []
            while isinstance(value, ast.Attribute) and len(parts) < 32:
                parts.append(value.attr)
                value = value.value
            if isinstance(value, ast.Name):
                parts.append(value.id)
                name = ".".join(reversed(parts))
            else:
                name = "<re-raise>" if node.exc is None else "<expr>"
            observations.append({"line": node.lineno, "exception": name, "enclosing_function": owner})
            if len(observations) > MAX_OBSERVATIONS:
                raise OverflowError("observation-budget")
        pending.extend((child, owner) for child in reversed(list(ast.iter_child_nodes(node))))
    return observations


def _alternate(raw: bytes, request_id: str, loss: str) -> dict[str, Any]:
    """Fresh declared grammar; observations remain review-only on this path."""
    from core.inventory._ts_cache import ParseBudgetExceeded, bounded

    reply = _empty(request_id, raw, loss)
    try:
        from importlib import import_module
        import tree_sitter
        tree_sitter_python = import_module("tree_sitter_python")
        parser = bounded(
            tree_sitter.Parser(tree_sitter.Language(tree_sitter_python.language())),
            label="python-worker-alternate",
        )
        tree = parser.parse(raw)
    except ParseBudgetExceeded:
        reply["losses"].append("alternate-parser-budget")
        return reply
    except (ImportError, OSError, ValueError, MemoryError, RecursionError):
        reply["losses"].append("alternate-parser-unavailable")
        return reply
    reply["backend"] = "tree-sitter-python"
    reply["losses"].append("alternate-semantic-incompleteness")
    pending = [tree.root_node]
    seen = 0
    definitions = []
    while pending:
        node = pending.pop()
        seen += 1
        if seen > MAX_NODES:
            reply["losses"].append("node-budget")
            break
        if node.type in ("function_definition", "class_definition") and not node.has_error:
            name = node.child_by_field_name("name")
            if name is not None and name.type == "identifier" and name.text == raw[name.start_byte:name.end_byte]:
                try:
                    spelling = name.text.decode("utf-8")
                except UnicodeDecodeError:
                    spelling = ""
                if spelling.isidentifier() and len(spelling) <= 256:
                    definitions.append({
                        "name": spelling, "kind": "function" if node.type == "function_definition" else "class",
                        "line_start": node.start_point[0] + 1,
                        "line_end": node.end_point[0] + 1,
                        "signature": raw[node.start_byte:min(node.end_byte, node.start_byte + 512)].decode("utf-8", errors="replace").split("\n", 1)[0],  # line-model: disclose only the raw first-LF AST-node prefix, including any CR; AST byte/row coordinates stay original
                    })
                    if len(definitions) >= MAX_OBSERVATIONS:
                        reply["losses"].append("observation-budget")
                        break
        pending.extend(reversed(node.named_children))
    reply["definitions"] = definitions
    # Even an error-free alternate grammar does not acquire AST handler or
    # absence authority, and partial observations cannot establish emptiness.
    return reply


def _analyse_source(raw: bytes, request_id: str) -> dict[str, Any]:
    """Pure classification seam; the executable owner separately enforces limits."""
    if len(raw) > MAX_SOURCE_BYTES:
        return _empty(request_id, raw, "source-byte-budget")
    try:
        source = raw.decode("utf-8")
    except UnicodeDecodeError:
        return _empty(request_id, raw, "source-encoding")
    parsed = _normalised(source)
    try:
        tree = ast.parse(parsed)
    except (SyntaxError, ValueError):
        return _alternate(raw, request_id, "source-parse-failed")
    except (MemoryError, RecursionError):
        return _alternate(raw, request_id, "parser-resource-limit")
    if not _bounded_ast(tree):
        return _empty(request_id, raw, "node-budget")
    try:
        from core.inventory.extractors import PythonExtractor
        from core.audit.fail_open_lang import _python_handlers_from_tree
        # Reuse the already bounded AST. Calling extract() would allocate a
        # second AST and could recursively dispatch a resource-fallback worker.
        items: list[CodeItem] = []
        PythonExtractor()._walk(tree, items, class_name=None)
        definitions = [item.to_dict() for item in items if item.kind in ("function", "class")]
        for definition in definitions:
            if len(definition["name"]) > 256:
                raise OverflowError("observation-budget")
            signature = definition.get("signature")
            if isinstance(signature, str) and len(signature) > 512:
                definition["signature"] = signature[:496] + " … [truncated]"
        handlers = []
        for item in _python_handlers_from_tree(parsed, "<captured>", tree):
            record = item.to_dict()
            record.update(enclosing_function=item.enclosing_function,
                          try_calls=item.try_calls, try_span=item.try_span)
            handlers.append(record)
        raises = _raise_observations(tree)
        if len(definitions) > MAX_OBSERVATIONS or len(handlers) > MAX_OBSERVATIONS:
            raise OverflowError("observation-budget")
        reply = _empty(request_id, raw, "")
        reply.update(backend="python-ast", parsed_source_sha256=_digest(parsed.encode("utf-8")),
                     coordinate_transform="universal-newlines", syntax_complete=True,
                     semantic_authority=True, definitions=definitions,
                     handlers=handlers, raises=raises, losses=[])
        # Classification can produce source-derived metadata. Refuse the
        # complete reply rather than sending an accepted clipped prefix.
        if len(json.dumps(reply, ensure_ascii=False).encode("utf-8")) > MAX_REPLY_BYTES:
            return _empty(request_id, raw, "output-byte-budget")
        return reply
    except (MemoryError, RecursionError):
        return _alternate(raw, request_id, "observation-resource-limit")
    except OverflowError:
        return _empty(request_id, raw, "observation-budget")


def main() -> int:
    """Owned executable protocol. Hard limits precede untrusted input reads."""
    request_id = ""
    raw = b""
    enforced: dict[str, int] = {}
    try:
        enforced = _enforce_limits(MAX_CPU_SECONDS, MAX_ADDRESS_SPACE_BYTES)
        request_raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
        if len(request_raw) > MAX_REQUEST_BYTES:
            raise ValueError("request-byte-budget")
        request = decode_protocol_json(request_raw)
        if (not isinstance(request, dict) or set(request) != {"version", "request_id", "source"}
                or type(request.get("version")) is not int or request.get("version") != VERSION
                or not isinstance(request.get("source"), str)
                or not isinstance(request.get("request_id"), str)
                or len(request["request_id"]) != 32
                or any(c not in "0123456789abcdef" for c in request["request_id"])):
            raise ValueError("request-schema")
        request_id = request["request_id"]
        raw = request["source"].encode("utf-8")
        reply = _analyse_source(raw, request_id)
        reply["limits_enforced"] = enforced
    except (OSError, ValueError, UnicodeError, MemoryError, RecursionError):
        reply = _empty(request_id, raw, "worker-limit-or-request-refused")
        reply["limits_enforced"] = enforced
    wire = json.dumps(reply, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(wire) > MAX_REPLY_BYTES:
        reply = _empty(request_id, raw, "output-byte-budget")
        reply["limits_enforced"] = enforced
        wire = json.dumps(reply, separators=(",", ":")).encode("utf-8")
    sys.stdout.buffer.write(wire)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    # Fixed owned entry point: never trust an ambient import root or target cwd.
    # Limits are installed before imports of the trusted RAPTOR classifiers.
    # The strict read grant covers core, not the surrounding checkout. Loading
    # its fixed package spec avoids listing an ungranted parent directory.
    import importlib.util
    core_path = Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location(
        "core", core_path / "__init__.py", submodule_search_locations=[str(core_path)])
    if spec is None or spec.loader is None:
        raise SystemExit(2)
    core_package = importlib.util.module_from_spec(spec)
    sys.modules["core"] = core_package
    spec.loader.exec_module(core_package)
    raise SystemExit(main())
