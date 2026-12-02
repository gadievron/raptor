"""Bounded reported compiler ranges against captured bytes, without authority.

This observation boundary accepts explicit byte coordinates only. Line markers,
compiler labels and matching token text do not authenticate a compiler run or
establish that a generated definition belongs to an original review unit.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib

from .compiler_inputs import CompilerInputBundle, CapturedCompilerInput


@dataclass(frozen=True)
class ReportedByteRange:
    logical_path: str
    start: int
    end: int
    expected_sha256: str


@dataclass(frozen=True)
class ReportedCompilerSpan:
    spelling: ReportedByteRange | None
    expansion: ReportedByteRange | None


@dataclass(frozen=True)
class CapturedByteRange:
    logical_path: str
    input_sha256: str
    start: int
    end: int
    range_sha256: str


@dataclass(frozen=True)
class CompilerSpanObservation:
    ordinal: int
    spelling: CapturedByteRange | None
    expansion: CapturedByteRange | None


@dataclass(frozen=True)
class CompilerSpanResult:
    observations: tuple[CompilerSpanObservation, ...] = ()
    losses: tuple[tuple[str, int], ...] = ()

    @property
    def compiler_authenticated(self) -> bool:
        return False

    @property
    def original_review_identity_verified(self) -> bool:
        return False


def observe_reported_spans(bundle: CompilerInputBundle, records: tuple[ReportedCompilerSpan, ...], *,
                           max_records: int = 4096, max_inputs: int = 4096,
                           max_input_bytes: int = 64 * 1024 * 1024,
                           max_range_bytes: int = 65536) -> CompilerSpanResult:
    """Keep spelling and expansion independent; reject inferred line ranges.

    The hashes bind each claimed range to immutable captured bytes. All output
    remains an unverified positive observation until a separate execution owner
    supplies authenticated source-manager provenance. Empty range losses say
    nothing about captured-input completeness or configuration coverage. No
    target IO takes place.
    """
    caps = (max_records, max_inputs, max_input_bytes, max_range_bytes)
    if any(type(cap) is not int or cap < 1 for cap in caps):
        raise ValueError("positive span budgets required")
    if (type(bundle) is not CompilerInputBundle or type(bundle.inputs) is not tuple
            or len(bundle.inputs) > max_inputs or type(records) is not tuple
            or len(records) > max_records):
        return CompilerSpanResult(losses=(("span-input-budget-or-shape", 1),))
    inputs = {}
    total = 0
    for item in bundle.inputs:
        if (type(item) is not CapturedCompilerInput or not isinstance(item.logical_path, str)
                or not item.logical_path or len(item.logical_path) > 4096
                or any(ord(char) < 32 or ord(char) == 127 or 0xD800 <= ord(char) <= 0xDFFF for char in item.logical_path)
                or item.logical_path.startswith("/") or "\\" in item.logical_path or ":" in item.logical_path
                or any(part in ("", ".", "..") for part in item.logical_path.split("/"))
                or item.logical_path in inputs or type(item.data) is not bytes):
            return CompilerSpanResult(losses=(("span-capture-shape", 1),))
        total += len(item.data)
        if total > max_input_bytes:
            return CompilerSpanResult(losses=(("span-capture-byte-budget", 1),))
        if hashlib.sha256(item.data).hexdigest() != item.sha256:
            return CompilerSpanResult(losses=(("span-capture-hash-mismatch", 1),))
        inputs[item.logical_path] = item
    losses: dict[str, int] = {}
    def lose(reason):
        losses[reason] = losses.get(reason, 0) + 1
    def bind(value):
        if value is None:
            return None
        if (type(value) is not ReportedByteRange or not isinstance(value.logical_path, str)
                or len(value.logical_path) > 4096 or type(value.start) is not int
                or type(value.end) is not int or not isinstance(value.expected_sha256, str)
                or len(value.expected_sha256) != 64):
            lose("reported-range-shape")
            return None
        item = inputs.get(value.logical_path)
        if item is None:
            lose("reported-range-input-unadmitted")
            return None
        if not 0 <= value.start < value.end <= len(item.data) or value.end - value.start > max_range_bytes:
            lose("reported-range-boundary-or-budget")
            return None
        digest = hashlib.sha256(item.data[value.start:value.end]).hexdigest()
        if digest != value.expected_sha256:
            lose("reported-range-content-mismatch")
            return None
        return CapturedByteRange(item.logical_path, item.sha256, value.start, value.end, digest)
    output = []
    for ordinal, record in enumerate(records):
        if type(record) is not ReportedCompilerSpan:
            lose("reported-span-shape")
            continue
        spelling, expansion = bind(record.spelling), bind(record.expansion)
        if spelling is None and expansion is None:
            lose("reported-span-unmapped")
            continue
        output.append(CompilerSpanObservation(ordinal, spelling, expansion))
    return CompilerSpanResult(tuple(output), tuple(sorted(losses.items())))
