"""/cve-diff fix localization → audit priors.

A ``/cve-diff run CVE-X`` leaves ``{CVE}.osv.json`` in its run
directory: the files the vendor's fix commit changed and (when
root-cause analysis ran) the defect's CWE plus the affected functions.
The audit never used any of it: functions in a file the vendor just
patched are prime variant-hunt and incomplete-fix territory, and the
root-cause CWE names the strategy family to hunt with.

At audit prep this bridge:

* discovers ``{CVE}.osv.json`` artifacts (own run dir first, then
  sibling run dirs gated by the own run's recorded target — same
  discovery contract as :mod:`core.audit.sca_bridge`);
* keeps only source-shaped diffs (a packaging/notes-only diff localizes
  nothing) and maps each fix-changed non-test file to its CVE facts;
* gives every gap in those files a priority boost, a per-CWE-family
  strategy hint, and a bounded context note through the sanctioned
  ``injected_hypotheses`` channel (the prompt renderer defangs the
  mechanism text; the note itself is built only from
  identifier-charset-restricted parts).

Bounded and best-effort throughout: a broken or missing /cve-diff
artifact must never affect the audit.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from core.json import load_json

from .sca_bridge import strategy_for_cwe

logger = logging.getLogger(__name__)

# Artifact budget mirrors core.orchestration.cvediff_bridge (the
# /cve-env consumer of the same {CVE}.osv.json record).
_MAX_ARTIFACT_BYTES = 8 * 1024 * 1024

# Flat priority boost for functions in files a CVE fix commit changed —
# same magnitude as SCORE_SCA_ADVISORY (a strong hint, not an
# entry-point override).
SCORE_CVEDIFF_FIX = 4.0

MAX_CVES = 8
MAX_FILES_PER_CVE = 32
MAX_FUNCTIONS = 6
MAX_NOTE_LEN = 300

# re.ASCII: unicode \d admits non-ASCII digit spellings that mint
# artifact names which never join the ASCII-keyed consumers.
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.ASCII)

# Identifier-charset restriction for everything that reaches the note:
# CWE ids, commit shas and function names come from the analysed diff
# and from model JSON.
_SAFE_CHARS_RE = re.compile(r"[^A-Za-z0-9_.:@/+~-]")


def _clean(value: Any, limit: int = 64) -> str:
    return _SAFE_CHARS_RE.sub("_", str(value or ""))[:limit]


def _find_cvediff_artifacts(out_dir: Path) -> list[Path]:
    """``{CVE}.osv.json`` artifacts: own run dir first, then siblings
    gated by the own run's recorded target. Newest first, one per CVE
    id (a re-run of the same CVE supersedes the older artifact)."""
    candidates: list[Path] = []
    try:
        out_dir = Path(out_dir)
        candidates.extend(p for p in out_dir.glob("CVE-*.osv.json")
                          if p.is_file())
        parent = out_dir.parent
        if parent.is_dir():
            from core.orchestration.run_discovery import (
                recorded_target_matches,
            )
            own_target = None
            try:
                meta = load_json(out_dir / ".raptor-run.json",
                                 max_bytes=1024 * 1024)
                own_target = ((meta or {}).get("target_path")
                              if isinstance(meta, dict) else None)
            except Exception:  # noqa: BLE001 — gate degrades to legacy
                own_target = None
            for sibling in parent.iterdir():
                if sibling == out_dir or not sibling.is_dir():
                    continue
                if own_target and not recorded_target_matches(
                        sibling, own_target):
                    continue
                candidates.extend(p for p in sibling.glob("CVE-*.osv.json")
                                  if p.is_file())
    except Exception:
        logger.debug("cve-diff artifact discovery failed", exc_info=True)
        return []

    valid = [p for p in candidates
             if _CVE_RE.fullmatch(p.name.removesuffix(".osv.json"))]
    valid.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    newest_per_cve: list[Path] = []
    seen: set[str] = set()
    for path in valid:
        cve = path.name.removesuffix(".osv.json")
        if cve in seen:
            continue
        seen.add(cve)
        newest_per_cve.append(path)
        if len(newest_per_cve) >= MAX_CVES:
            break
    return newest_per_cve


def _fix_commit(data: dict[str, Any]) -> str:
    for aff in data.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for event in rng.get("events") or []:
                if isinstance(event, dict) and event.get("fixed"):
                    return str(event["fixed"])
    return ""


def load_fix_priors(out_dir: Path) -> dict[str, dict[str, Any]]:
    """Build the per-file fix-localization prior map from /cve-diff
    output.

    Returns ``{fix-changed file (repo-relative) -> {"cve_id",
    "fix_commit", "cwe", "functions": [names], "strategies": [names]}}``.
    Files come from the diff's structured per-file view; test files and
    non-source-shaped diffs produce no priors.
    """
    priors: dict[str, dict[str, Any]] = {}
    for path in _find_cvediff_artifacts(Path(out_dir)):
        try:
            data = load_json(path, max_bytes=_MAX_ARTIFACT_BYTES)
        except Exception:  # noqa: BLE001 — skip the one bad artifact
            logger.debug("cve-diff artifact unreadable: %s", path,
                         exc_info=True)
            continue
        if not isinstance(data, dict):
            continue
        cve_id = str(data.get("id") or "")
        if not _CVE_RE.fullmatch(cve_id):
            continue
        dbs = data.get("database_specific")
        dbs = dbs if isinstance(dbs, dict) else {}
        shape = str(dbs.get("diff_shape") or "")
        if shape not in ("", "source"):
            continue  # packaging/notes-only diff localizes nothing

        cwe = ""
        functions: list[str] = []
        root_cause = dbs.get("root_cause")
        if isinstance(root_cause, dict):
            rc_cwe = _clean(root_cause.get("cwe_id"), 16).upper()
            if re.match(r"^CWE-\d{1,5}$", rc_cwe):
                cwe = rc_cwe
            for fn in root_cause.get("affected_functions") or []:
                fn = _clean(fn)
                if fn and fn not in functions:
                    functions.append(fn)
                if len(functions) >= MAX_FUNCTIONS:
                    break
        strategies = [s for s in (strategy_for_cwe(cwe),) if s]

        files_seen = 0
        for row in dbs.get("files") or []:
            if not isinstance(row, dict) or row.get("is_test"):
                continue
            fp = row.get("path")
            if not isinstance(fp, str) or not fp:
                continue
            if files_seen >= MAX_FILES_PER_CVE:
                break
            files_seen += 1
            # Newest artifact wins per file (iteration is newest-first).
            priors.setdefault(fp, {
                "cve_id": cve_id,
                "fix_commit": _clean(_fix_commit(data), 40),
                "cwe": cwe,
                "functions": list(functions),
                "strategies": list(strategies),
            })

    if priors:
        logger.info(
            "cve-diff bridge: fix-localization priors for %d file(s)",
            len(priors),
        )
    return priors


def _fix_note(info: dict[str, Any]) -> str:
    commit = info["fix_commit"][:12]
    fns = ", ".join(info["functions"][:MAX_FUNCTIONS])
    note = (
        f"a /cve-diff run localized {info['cve_id']} to this file"
        f"{' (fix commit ' + commit + ')' if commit else ''}"
        f"{'; root cause ' + info['cwe'] if info['cwe'] else ''}"
        f"{'; patched functions: ' + fns if fns else ''}"
        f" — check whether the fix is complete here and hunt sibling "
        f"variants of the patched defect in this file"
    )
    return note[:MAX_NOTE_LEN]


def apply_cvediff_advisories(
    gaps: list[dict[str, Any]],
    out_dir: Path | None,
) -> int:
    """Apply fix-localization priors to gaps in CVE-fix-changed files.

    Mutates matching gaps: ``priority_score`` boost, the root-cause
    CWE's strategy family appended to ``gap["strategies"]``, and one
    bounded ``injected_hypotheses`` note (rendered defanged by the
    prompt layer). Returns the number of gaps boosted. Never raises.
    """
    if not gaps or out_dir is None:
        return 0
    try:
        priors = load_fix_priors(Path(out_dir))
    except Exception:
        logger.debug("cve-diff fix prior load failed", exc_info=True)
        return 0
    if not priors:
        return 0

    boosted = 0
    for gap in gaps:
        info = priors.get(gap.get("file", ""))
        if info is None:
            continue
        gap["priority_score"] = (
            (gap.get("priority_score") or 0) + SCORE_CVEDIFF_FIX
        )
        gap["cvediff_fix"] = {
            "cve_id": info["cve_id"],
            "fix_commit": info["fix_commit"],
            "cwe": info["cwe"],
        }
        strategies = list(gap.get("strategies") or [])
        for s in info["strategies"]:
            if s not in strategies:
                strategies.append(s)
        gap["strategies"] = strategies
        # "Never raises" (docstring contract): a malformed gap — a
        # non-list injected_hypotheses or a non-dict entry — must not
        # AttributeError outside the try above.
        hyps = gap.get("injected_hypotheses")
        if not isinstance(hyps, list):
            hyps = []
            gap["injected_hypotheses"] = hyps
        if not any(
            isinstance(h, dict) and h.get("source") == "cvediff_fix"
            for h in hyps
        ):
            hyps.append({
                "mechanism": _fix_note(info),
                "confidence": "medium" if info["cwe"] else "low",
                "source": "cvediff_fix",
            })
        boosted += 1

    if boosted:
        logger.info(
            "cve-diff bridge: boosted %d gap(s) in fix-changed files",
            boosted,
        )
    return boosted
