"""Bounded capture of explicitly admitted compiler-input bytes.

Each open is anchored beneath the supplied root. Captured bytes remain stable
when the original files change, but independent file opens do not establish a
coherent filesystem snapshot. This data contract neither selects a compiler nor
proves execution, dependency closure, configuration coverage or source mapping.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import re

from core.json import dumps_canonical
from core.source.beneath import open_regular_beneath


@dataclass(frozen=True)
class CompilerInputLimits:
    max_files: int = 4096
    max_file_bytes: int = 8 * 1024 * 1024
    max_total_bytes: int = 64 * 1024 * 1024
    max_path_bytes: int = 4096


@dataclass(frozen=True)
class CapturedCompilerInput:
    logical_path: str
    data: bytes = field(repr=False)
    sha256: str


@dataclass(frozen=True)
class CompilerInputLoss:
    logical_path: str | None
    reason: str


@dataclass(frozen=True)
class CompilerInputBundle:
    source: str | None
    configuration_id: str
    inputs: tuple[CapturedCompilerInput, ...]
    losses: tuple[CompilerInputLoss, ...]
    bundle_id: str
    source_sha256: str | None
    # These are descriptive constants, never inferred from successful reads.
    coherent_snapshot: bool = field(default=False, init=False)
    compiler_authenticated: bool = field(default=False, init=False)
    dependency_closure_verified: bool = field(default=False, init=False)

    @property
    def captured_inputs_complete(self) -> bool:
        """Whether every explicitly requested input, including source, survived."""
        return not self.losses and self.source_sha256 is not None

    def manifest(self) -> tuple[tuple[str, str, int], ...]:
        """Logical paths, exact captured-byte hashes and sizes; no host paths."""
        return tuple((item.logical_path, item.sha256, len(item.data)) for item in self.inputs)


def _logical_path(value: object, limit: int) -> str | None:
    if (not isinstance(value, str) or not value or len(value) > limit
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or "\\" in value or ":" in value or value.startswith("/")
            or any(part in ("", ".", "..") for part in value.split("/"))):
        return None
    try:
        encoded = value.encode("utf-8")
    except UnicodeError:
        return None
    if len(encoded) > limit or any(len(part.encode("utf-8")) > 255 for part in value.split("/")):
        return None
    return value


def _stamp(stat: os.stat_result) -> tuple[int, ...]:
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def capture_compiler_inputs(
    root: Path, *, source: str, inputs: tuple[str, ...], configuration_id: str,
    limits: CompilerInputLimits = CompilerInputLimits(),
) -> CompilerInputBundle:
    """Copy a finite explicit set into immutable owned memory, without tools.

    ``configuration_id`` is an opaque caller binding, not authenticated build
    evidence. The source is captured even when omitted from ``inputs``. Invalid
    paths and unreadable/changing/oversized files produce bounded losses; valid
    sibling bytes survive. Root replacement between opens remains unverified.
    """
    if any(type(value) is not int or value <= 0 for value in (
        limits.max_files, limits.max_file_bytes, limits.max_total_bytes, limits.max_path_bytes,
    )):
        raise ValueError("capture limits must be positive integers")
    if (not isinstance(configuration_id, str) or not configuration_id
            or len(configuration_id) > 256
            or any(0xD800 <= ord(char) <= 0xDFFF for char in configuration_id)
            or re.search(r"[\x00-\x1f\x7f]", configuration_id)):
        raise ValueError("configuration_id must be a bounded nonempty binding")
    root = Path(root)
    if not root.is_absolute():
        raise ValueError("capture root must be absolute")
    if not isinstance(inputs, tuple):
        raise TypeError("inputs must be an explicitly bounded tuple")
    losses: list[CompilerInputLoss] = []
    valid_source = _logical_path(source, limits.max_path_bytes)
    if valid_source is None:
        losses.append(CompilerInputLoss(None, "source-path-invalid"))
    # Inspect at most the file budget, including source. Never traverse an
    # unbounded iterable or retain one loss per omitted entry.
    requested: set[str] = {valid_source} if valid_source is not None else set()
    if len(inputs) > limits.max_files:
        losses.append(CompilerInputLoss(None, "input-count-limit"))
    for value in inputs[:limits.max_files]:
        logical = _logical_path(value, limits.max_path_bytes)
        if logical is None:
            losses.append(CompilerInputLoss(None, "input-path-invalid"))
        else:
            requested.add(logical)
    if len(requested) > limits.max_files:
        losses.append(CompilerInputLoss(None, "input-count-limit"))
        # Prefer the source while deterministically choosing the admitted prefix.
        retained = sorted(requested - {valid_source})[:limits.max_files - 1]
        requested = set(retained) | ({valid_source} if valid_source is not None else set())
    captured: list[CapturedCompilerInput] = []
    bytes_read = 0
    for logical in sorted(requested):
        remaining = min(limits.max_file_bytes, limits.max_total_bytes - bytes_read)
        if remaining <= 0:
            losses.append(CompilerInputLoss(logical, "total-byte-limit"))
            continue
        try:
            opened = open_regular_beneath(root, Path(logical), "rb")
            if opened is None:
                losses.append(CompilerInputLoss(logical, "input-unavailable"))
                continue
            with opened as stream:
                before = os.fstat(stream.fileno())
                if before.st_size > remaining:
                    losses.append(CompilerInputLoss(logical, "input-byte-limit"))
                    continue
                data = stream.read(remaining + 1)
                bytes_read += len(data)
                after = os.fstat(stream.fileno())
        except (OSError, ValueError):
            losses.append(CompilerInputLoss(logical, "input-unavailable"))
            continue
        if len(data) > remaining:
            losses.append(CompilerInputLoss(logical, "input-byte-limit"))
            continue
        if _stamp(before) != _stamp(after) or len(data) != after.st_size:
            losses.append(CompilerInputLoss(logical, "input-changed-during-capture"))
            continue
        captured.append(CapturedCompilerInput(logical, data, hashlib.sha256(data).hexdigest()))
    source_hash = next((item.sha256 for item in captured if item.logical_path == valid_source), None)
    manifest = [[item.logical_path, item.sha256, len(item.data)] for item in captured]
    identity = {"version": 1, "source": valid_source, "configuration_id": configuration_id,
                "inputs": manifest, "losses": [[loss.logical_path, loss.reason] for loss in losses]}
    bundle_id = hashlib.sha256(dumps_canonical(identity).encode("utf-8")).hexdigest()
    return CompilerInputBundle(valid_source, configuration_id, tuple(captured), tuple(losses),
                               bundle_id, source_hash)
