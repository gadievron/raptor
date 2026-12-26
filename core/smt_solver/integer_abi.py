"""Explicit target integer layouts, validation and stable proof context.

No host probing, binary inspection, source parsing or audit orchestration.
"""

from dataclasses import asdict, dataclass
import re
from typing import Any


@dataclass(frozen=True)
class IntegerABI:
    name: str
    char_bits: int
    short_bits: int
    int_bits: int
    long_bits: int
    long_long_bits: int
    representation: str
    source: str = "explicit"

    def __post_init__(self):
        # Metadata selects arithmetic semantics. Snapshot stored characters
        # before comparisons, hashing or record serialization can dispatch.
        for field in ("name", "representation", "source"):
            value = getattr(self, field)
            if not isinstance(value, str):
                raise ValueError(f"invalid integer ABI {field}")
            try:
                text = str.__str__(value)
            except TypeError as exc:
                raise ValueError(f"invalid integer ABI {field}") from exc
            object.__setattr__(self, field, text)
        if self.source not in {"explicit", "host-assumption", "binary-platform"}:
            raise ValueError("unsupported integer ABI source")
        if self.representation != "twos-complement-no-padding":
            raise ValueError("unsupported integer representation")
        widths = (
            self.char_bits,
            self.short_bits,
            self.int_bits,
            self.long_bits,
            self.long_long_bits,
        )
        if not isinstance(self.name, str) or not re.fullmatch(
            r"[a-zA-Z0-9_-]{1,80}", self.name
        ):
            raise ValueError("invalid integer ABI name")
        if any(
            type(width) is not int or width not in {8, 16, 32, 64} for width in widths
        ):
            raise ValueError("unsupported integer ABI width")
        if (
            widths != tuple(sorted(widths))
            or self.short_bits < 16
            or self.int_bits < 16
            or self.long_bits < 32
            or self.long_long_bits < 64
        ):
            raise ValueError("inconsistent integer ABI widths")

    def record(self):
        return asdict(self)


IntegerABIInput = IntegerABI | str | dict[str, Any] | None

INTEGER_ABIS = {
    "ilp32": IntegerABI("ilp32", 8, 16, 32, 32, 64, "twos-complement-no-padding"),
    "lp64": IntegerABI("lp64", 8, 16, 32, 64, 64, "twos-complement-no-padding"),
    "llp64": IntegerABI("llp64", 8, 16, 32, 32, 64, "twos-complement-no-padding"),
    "ilp64": IntegerABI("ilp64", 8, 16, 64, 64, 64, "twos-complement-no-padding"),
    "i16": IntegerABI("i16", 8, 16, 16, 32, 64, "twos-complement-no-padding"),
}


def resolve_integer_abi(value: IntegerABIInput) -> IntegerABI | None:
    """Resolve named layouts, exact ABI values or validated broker records.

    Subclasses cannot supply a model: overridable validation, attributes or
    record methods can make arithmetic and its cache context disagree.
    Construct an IntegerABI value or pass a record of its declared fields.
    """
    if isinstance(value, IntegerABI):
        return value if type(value) is IntegerABI else None
    if isinstance(value, str):
        try:
            name = str.__str__(value)
        except TypeError:
            return None
        return INTEGER_ABIS.get(name)
    if isinstance(value, dict):
        try:
            return IntegerABI(**dict(dict.items(value)))
        except (TypeError, ValueError):
            return None
    return None


def integer_abi_record(value):
    abi = resolve_integer_abi(value)
    return abi.record() if abi is not None else None


def integer_abi_key(value):
    """Stable scalar cache context, including every measured width."""
    from core.json import dumps_canonical

    record = integer_abi_record(value)
    return dumps_canonical(record) if record is not None else "unknown"
