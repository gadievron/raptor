"""Says which scan results an audit used: one line at the start, the same in the report."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.json import load_json, save_json

logger = logging.getLogger(__name__)

EVIDENCE_FILE = "scan-evidence.json"


def _count(number: int, one: str, many: str) -> str:
    return f"{number} {one if number == 1 else many}"


def _duration(seconds: float) -> str:
    for size, one, many in ((86400, "day", "days"), (3600, "hour", "hours"), (60, "minute", "minutes")):
        if seconds >= size:
            return _count(int(seconds // size), one, many)
    return "less than a minute"


@dataclass
class ScanEvidence:
    """What the audit could compare its own reviews with."""

    #: Results that were in the folder of this run when the audit started.
    own: bool = False
    #: When each earlier run of the project that gave results wrote them.
    earlier_runs: list[float] = field(default_factory=list)
    #: Databases that CodeQL scanned for this audit.
    codeql: int = 0

    def line(self, now: float | None = None) -> str:
        now = time.time() if now is None else now
        used = []
        if self.own:
            used.append("those already in this run")
        if self.earlier_runs:
            age = _duration(max(0.0, now - max(self.earlier_runs)))
            used.append(f"those of an earlier run ({age} old)" if len(self.earlier_runs) == 1 else
                        f"those of {len(self.earlier_runs)} earlier runs (the newest {age} old)")
        if self.codeql:
            used.append(f"a CodeQL scan of {_count(self.codeql, 'database', 'databases')}")
        if used:
            return f"Scan results used: {', '.join(used)}."
        return ("No scan results to use: the audit continues without them. "
                "A /scan of the same project beforehand gives it more to compare with.")

    def save(self, out_dir: Path, line: str) -> None:
        try:
            save_json(Path(out_dir) / EVIDENCE_FILE, {"summary": line})
        except Exception:  # noqa: BLE001 — the line was already shown
            logger.debug("scan evidence not saved", exc_info=True)


def load_scan_evidence(out_dir: Path) -> str:
    """The saved line, or an empty text."""
    data: Any = load_json(Path(out_dir) / EVIDENCE_FILE, max_bytes=64 * 1024)
    text = data.get("summary") if isinstance(data, dict) else None
    return text if isinstance(text, str) else ""
