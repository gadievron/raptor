"""Bounded one-shot Python parsing through the untrusted-data sandbox.

No caller-provided executable, source path or import root is accepted. A native
sandbox refusal is an explicit unavailable result, never an in-process retry.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import sys
import threading
from typing import Any

from . import _python_parse_child as child


_WORKER_SLOTS = threading.BoundedSemaphore(2)


@dataclass(frozen=True)
class PythonParseResult:
    source_sha256: str
    parsed_source_sha256: str
    coordinate_transform: str = "identity"
    backend: str = "none"
    syntax_complete: bool = False
    semantic_authority: bool = False
    definitions: tuple[dict[str, Any], ...] = ()
    handlers: tuple[dict[str, Any], ...] = ()
    raises: tuple[dict[str, Any], ...] = ()
    losses: tuple[str, ...] = ()


def _refused(raw: bytes, loss: str) -> PythonParseResult:
    digest = hashlib.sha256(raw).hexdigest()
    return PythonParseResult(digest, digest, losses=(loss,))


def _memory_supported() -> bool:
    # RLIMIT_AS is not a hard address-space ceiling on macOS.
    return sys.platform.startswith("linux")


def _validate_reply(wire: bytes, raw: bytes, request_id: str) -> PythonParseResult:
    if not wire or len(wire) > child.MAX_REPLY_BYTES:
        return _refused(raw, "worker-output-budget")
    try:
        reply = child.decode_protocol_json(wire)
    except (ValueError, UnicodeError, RecursionError, MemoryError):
        return _refused(raw, "worker-reply-invalid")
    expected = {"version", "request_id", "source_sha256", "parsed_source_sha256",
                "coordinate_transform", "backend", "syntax_complete", "semantic_authority",
                "definitions", "handlers", "raises", "losses", "limits_enforced"}
    if not isinstance(reply, dict) or set(reply) != expected:
        return _refused(raw, "worker-reply-schema")
    transform = reply["coordinate_transform"]
    parsed = raw
    if transform == "universal-newlines":
        parsed = raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    elif transform != "identity":
        return _refused(raw, "worker-reply-transform")
    if (type(reply["version"]) is not int or reply["version"] != child.VERSION
            or reply["request_id"] != request_id
            or reply["source_sha256"] != hashlib.sha256(raw).hexdigest()
            or reply["parsed_source_sha256"] != hashlib.sha256(parsed).hexdigest()):
        return _refused(raw, "worker-reply-identity")
    limits = reply["limits_enforced"]
    if (not isinstance(limits, dict) or set(limits) != {"cpu_seconds", "address_space_bytes"}
            or type(limits["cpu_seconds"]) is not int
            or not 0 < limits["cpu_seconds"] <= child.MAX_CPU_SECONDS
            or type(limits["address_space_bytes"]) is not int
            or not 0 < limits["address_space_bytes"] <= child.MAX_ADDRESS_SPACE_BYTES):
        return _refused(raw, "worker-hard-limits-unverified")
    if (reply["backend"] not in ("none", "python-ast", "tree-sitter-python")
            or type(reply["syntax_complete"]) is not bool
            or type(reply["semantic_authority"]) is not bool
            or not isinstance(reply["losses"], list) or len(reply["losses"]) > 32
            or any(not isinstance(loss, str) or not loss or len(loss) > 128 for loss in reply["losses"])):
        return _refused(raw, "worker-reply-schema")
    if ((reply["backend"] != "python-ast" or reply["losses"] or not reply["syntax_complete"])
            and reply["semantic_authority"]):
        return _refused(raw, "worker-reply-authority")
    if (reply["backend"] != "python-ast" and reply["syntax_complete"]
            or reply["syntax_complete"] and reply["losses"]
            or reply["backend"] == "none" and any(reply[key] for key in ("definitions", "handlers", "raises"))
            or reply["backend"] == "tree-sitter-python" and (reply["handlers"] or reply["raises"])):
        return _refused(raw, "worker-reply-authority")
    line_count = max(1, len(raw.splitlines()))
    for channel in ("definitions", "handlers", "raises"):
        records = reply[channel]
        if (not isinstance(records, list) or len(records) > child.MAX_OBSERVATIONS
                or any(not isinstance(record, dict) for record in records)):
            return _refused(raw, "worker-observation-schema")
        for record in records:
            line = record.get("line_start") if channel == "definitions" else record.get("line")
            if type(line) is not int or not 1 <= line <= line_count:
                return _refused(raw, "worker-observation-coordinate")
            if channel == "definitions":
                name, end = record.get("name"), record.get("line_end")
                if (not isinstance(name, str) or not name or len(name) > 256
                        or type(end) is not int or not line <= end <= line_count
                        or record.get("kind") not in ("function", "class")):
                    return _refused(raw, "worker-observation-schema")
    for record in reply["definitions"]:
        allowed = {"name", "kind", "line_start", "line_end", "checked_by", "signature", "metadata"}
        if (set(record) - allowed or record.get("checked_by", []) != []
                or (record.get("signature") is not None
                    and (not isinstance(record["signature"], str) or len(record["signature"]) > 512))):
            return _refused(raw, "worker-observation-schema")
        metadata = record.get("metadata")
        if metadata is None:
            continue
        if (not isinstance(metadata, dict) or set(metadata) - {
                "class_name", "visibility", "attributes", "return_type", "parameters", "class_attributes"}):
            return _refused(raw, "worker-observation-schema")
        for key in ("class_name", "visibility", "return_type"):
            value = metadata.get(key)
            if value is not None and (not isinstance(value, str) or len(value) > 4096):
                return _refused(raw, "worker-observation-schema")
        for key in ("attributes", "class_attributes"):
            values = metadata.get(key, [])
            if (not isinstance(values, list) or len(values) > 1024
                    or any(not isinstance(value, str) or len(value) > 4096 for value in values)):
                return _refused(raw, "worker-observation-schema")
        parameters = metadata.get("parameters", [])
        if (not isinstance(parameters, list) or len(parameters) > 1024
                or any(not isinstance(pair, list) or len(pair) != 2
                       or not isinstance(pair[0], str) or len(pair[0]) > 4096
                       or (pair[1] is not None and (not isinstance(pair[1], str) or len(pair[1]) > 4096))
                       for pair in parameters)):
            return _refused(raw, "worker-observation-schema")
    def short(value: Any, maximum: int = 1024) -> bool:
        return isinstance(value, str) and len(value) <= maximum

    for record in reply["handlers"]:
        if (set(record) != {"idiom", "line", "caught", "broad", "outcome_kind",
                            "permissive_value", "code", "parser", "enclosing_function",
                            "try_calls", "try_span"}
                or any(not short(record.get(key), 16384 if key == "code" else 1024)
                       for key in ("idiom", "outcome_kind", "permissive_value", "code",
                                   "parser", "enclosing_function"))
                or type(record["broad"]) is not bool):
            return _refused(raw, "worker-observation-schema")
        for key in ("caught", "try_calls"):
            if (not isinstance(record[key], list) or len(record[key]) > child.MAX_OBSERVATIONS
                    or any(not short(value) for value in record[key])):
                return _refused(raw, "worker-observation-schema")
        span = record["try_span"]
        if (span is not None and (not isinstance(span, list) or len(span) != 2
                or any(type(value) is not int for value in span)
                or not 1 <= span[0] <= span[1] <= line_count)):
            return _refused(raw, "worker-observation-coordinate")
    for record in reply["raises"]:
        if (set(record) != {"line", "exception", "enclosing_function"}
                or not short(record["exception"]) or not short(record["enclosing_function"])):
            return _refused(raw, "worker-observation-schema")
    return PythonParseResult(
        source_sha256=reply["source_sha256"], parsed_source_sha256=reply["parsed_source_sha256"],
        coordinate_transform=transform, backend=reply["backend"],
        syntax_complete=reply["syntax_complete"], semantic_authority=reply["semantic_authority"],
        definitions=tuple(reply["definitions"]), handlers=tuple(reply["handlers"]),
        raises=tuple(reply["raises"]), losses=tuple(reply["losses"]),
    )


def parse_captured_python(source: str, *, scratch_parent: Path | None = None) -> PythonParseResult:
    """Parse captured UTF-8 data with finite owned runtime and capture budgets.

    Cancellation propagates through the sandbox owner so its process-group
    teardown runs. Neither sandbox refusal nor timeout permits a host retry.
    """
    if len(source) > child.MAX_SOURCE_BYTES:
        return _refused(b"", "source-byte-budget")
    try:
        raw = source.encode("utf-8")
    except UnicodeError:
        return _refused(b"", "source-encoding")
    if len(raw) > child.MAX_SOURCE_BYTES:
        return _refused(raw, "source-byte-budget")
    if not _memory_supported():
        return _refused(raw, "hard-address-space-limit-unavailable")
    if not _WORKER_SLOTS.acquire(blocking=False):
        return _refused(raw, "parser-worker-capacity")
    try:
        return _dispatch_captured_python(source, raw, scratch_parent=scratch_parent)
    finally:
        _WORKER_SLOTS.release()


def _dispatch_captured_python(source: str, raw: bytes, *, scratch_parent: Path | None) -> PythonParseResult:
    from core.config import RaptorConfig
    from core.run.scratch import scratch_dir
    from core.sandbox import capture_truncated, is_synthetic, python_runtime_tool_paths
    from core.sandbox.context import run_untrusted
    from core.sandbox.errors import SandboxSetupError

    request_id = secrets.token_hex(16)
    wire = json.dumps({"version": child.VERSION, "request_id": request_id, "source": source},
                      ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(wire) > child.MAX_REQUEST_BYTES:
        return _refused(raw, "request-byte-budget")
    entry = Path(child.__file__).resolve()
    trusted_core = entry.parent.parent
    with scratch_dir("python-parse-", dir=scratch_parent) as scratch:
        try:
            result = run_untrusted(
                [str(Path(sys.executable).resolve()), "-I", "-B", str(entry)],
                output=str(scratch), cwd=str(scratch), profile="strict",
                caller_label="python_parse_worker", restrict_reads=True, fake_home=True,
                tool_paths=[str(entry), str(trusted_core), *python_runtime_tool_paths()],
                env=RaptorConfig.get_safe_env(), input=wire,
                capture_output=True, text=False, timeout=6,
                max_capture_bytes=child.MAX_REPLY_BYTES,
                limits={"cpu_seconds": child.MAX_CPU_SECONDS,
                        "memory_mb": child.MAX_ADDRESS_SPACE_BYTES // (1024 * 1024),
                        "nproc": 4, "max_file_mb": 1},
            )
        except SandboxSetupError:
            return _refused(raw, "parser-sandbox-unavailable")
        except subprocess.TimeoutExpired:
            return _refused(raw, "parser-worker-timeout")
        except (OSError, ValueError):
            return _refused(raw, "parser-worker-unavailable")
        if is_synthetic(result) or any(capture_truncated(result)):
            return _refused(raw, "parser-worker-capture-incomplete")
        if result.returncode != 0:
            return _refused(raw, "parser-worker-failed")
        if not isinstance(result.stdout, bytes):
            return _refused(raw, "worker-reply-invalid")
        return _validate_reply(result.stdout, raw, request_id)
