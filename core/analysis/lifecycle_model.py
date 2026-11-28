"""Guard and site data model for guard-conjunction collection.

A :class:`Guard` is one condition dominating a code site; a
:class:`WriteSite` / :class:`ReadSite` records a field access together
with the conjunction of guards dominating it.  The producer is
:mod:`core.analysis.lifecycle_collector`, whose guard extraction also
serves the audit release-order, field-census, and resource-bounds
checkers.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Guard:
    """One condition that dominates a code site."""

    condition: str
    file: str
    line: int
    polarity: bool = True
    smt_parseable: bool = False

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "condition": self.condition,
            "file": self.file,
            "line": self.line,
        }
        if not self.polarity:
            d["polarity"] = False
        if self.smt_parseable:
            d["smt_parseable"] = True
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Guard:
        return cls(
            condition=data["condition"],
            file=data["file"],
            line=data["line"],
            polarity=data.get("polarity", True),
            smt_parseable=data.get("smt_parseable", False),
        )


@dataclass(frozen=True)
class WriteSite:
    """One site where a state field is assigned a value."""

    file: str
    line: int
    function: str
    guards: frozenset[Guard]

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "function": self.function,
            "guards": [g.to_dict() for g in sorted(self.guards, key=lambda g: (g.file, g.line))],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WriteSite:
        return cls(
            file=data["file"],
            line=data["line"],
            function=data["function"],
            guards=frozenset(Guard.from_dict(g) for g in data.get("guards", [])),
        )


@dataclass(frozen=True)
class ReadSite:
    """One site where a state field is consumed in a security-relevant check."""

    file: str
    line: int
    function: str
    guards: frozenset[Guard]
    security_relevant: bool = True

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "file": self.file,
            "line": self.line,
            "function": self.function,
            "guards": [g.to_dict() for g in sorted(self.guards, key=lambda g: (g.file, g.line))],
        }
        if not self.security_relevant:
            d["security_relevant"] = False
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReadSite:
        return cls(
            file=data["file"],
            line=data["line"],
            function=data["function"],
            guards=frozenset(Guard.from_dict(g) for g in data.get("guards", [])),
            security_relevant=data.get("security_relevant", True),
        )
