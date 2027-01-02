"""Coverage — per-run tool EXECUTION detail (record-backed).

Coverage *state* (what's examined, verdicts, kinds, %) is owned by the
persistent store and rendered by ``store_summary.py`` (the single coverage
report). This module holds the complementary per-run *execution* detail read
from the ``coverage-<tool>.json`` records — which files each tool examined, the
rules/packs it applied, files it failed to process, and the Semgrep
policy-group validation — shown alongside the store-backed report rather than
folded into it (run-scoped diagnostics, not durable coverage). Also home to
``_match_to_inventory`` (path normalisation shared with the importer).
"""

from pathlib import Path
from typing import Any

from .record import files_not_fully_analysed, load_records
from .schema import iter_file_entries


def execution_detail(run_dirs, checklist: dict[str, Any]) -> dict[str, Any]:
    """Per-run tool EXECUTION detail — NOT coverage state (that's the store's).

    Reads the per-run ``coverage-<tool>.json`` records across ``run_dirs``:
    which files each tool examined (count vs the inventory total), the
    rules/packs it applied, files it failed to process, and its version; plus
    the Semgrep policy-group validation (configured groups NOT used). This is
    run-scoped diagnostic info — "did the scanners run correctly" — shown
    alongside the durable store-backed coverage view, not folded into it.
    """
    files = list(iter_file_entries(checklist)) if checklist else []
    files_total = len(files)
    inv_paths = {
        fe.get("path") for fe in files
        if fe.get("path") and isinstance(fe.get("path"), str)
    }

    def _strs(value: Any) -> list[str]:
        # Records are run-dir JSON: keep only string members — a
        # non-string (or unhashable) element crashed the set updates
        # and the sorted() views below on every render.
        if not isinstance(value, list):
            return []
        return [v for v in value if isinstance(v, str)]

    inv_index = _inventory_name_index(inv_paths)
    tools: dict[str, Any] = {}
    for rd in run_dirs:
        for rec in load_records(Path(rd)):
            if not isinstance(rec, dict):
                # load_records may yield one legacy list-of-records
                # element (an audit-loader contract, spliced flat
                # there) — this render lane consumes record OBJECTS
                # only; a list rec crashed every summary render.
                continue
            tool = rec.get("tool")
            if not tool:
                continue
            t = tools.setdefault(tool, {
                "examined": set(), "rules_applied": set(), "packs": set(),
                "files_failed": [], "not_fully_analysed": set(), "version": None,
            })
            for p in _strs(rec.get("files_examined")):
                t["examined"].add(_match_to_inventory(p, inv_paths, inv_index) or p)
            t["rules_applied"].update(_strs(rec.get("rules_applied")))
            t["packs"].update(_strs(rec.get("packs")))
            # files_failed rows are dicts ({path, reason}) and only
            # ever COUNTED — keep any element, but only from a real
            # list (a string value would extend char-by-char).
            ff = rec.get("files_failed")
            if isinstance(ff, list):
                t["files_failed"].extend(ff)
            t["not_fully_analysed"].update(
                _match_to_inventory(p, inv_paths, inv_index) or p
                for p in files_not_fully_analysed(rec))
            if rec.get("version"):
                t["version"] = rec["version"]

    out_tools: dict[str, Any] = {}
    for tool, t in sorted(tools.items()):
        examined = len(t["examined"] & inv_paths) if inv_paths else len(t["examined"])
        out_tools[tool] = {
            "files_examined": examined,
            "files_total": files_total,
            "rules_applied": sorted(t["rules_applied"]),
            "packs": sorted(t["packs"]),
            "files_failed": t["files_failed"],
            "not_fully_analysed": sorted(t["not_fully_analysed"]),
            "version": t["version"],
        }
    return {"tools": out_tools, "missing_groups": _missing_semgrep_groups(out_tools)}


def _missing_semgrep_groups(tools: dict[str, Any]) -> list:
    """Configured Semgrep policy groups that the run did NOT use, or []."""
    semgrep = tools.get("semgrep")
    if not semgrep:
        return []
    try:
        from core.config import RaptorConfig
        all_groups = set(RaptorConfig.POLICY_GROUP_TO_SEMGREP_PACK.keys())
        return sorted(all_groups - set(semgrep.get("rules_applied") or []))
    except (AttributeError, ImportError) as exc:
        # Narrowed: a renamed constant must surface, not silently claim
        # complete policy coverage (the audit flagged this).
        from core.logging import get_logger
        get_logger().warning(
            "coverage.execution_detail: policy-group reflection failed: %s; "
            "omitting policy-coverage check", exc)
        return []


def about_unfinished(files: list[str]) -> str:
    """Names the files that a tool read without a complete result, and says what to do."""
    from core.security.log_sanitisation import sanitise_for_terminal
    shown = ", ".join(sanitise_for_terminal(file, max_len=200) for file in files[:5])
    more = f" and {len(files) - 5} more" if len(files) > 5 else ""
    return (f"Not fully analysed: {shown}{more}. Findings may be missing there. "
            "Read such files yourself, or scan them with another tool as well.")


def format_execution_detail(detail: dict[str, Any]) -> str:
    """Render :func:`execution_detail` as an operator-facing section ('' if none)."""
    tools = detail.get("tools") or {}
    if not tools:
        return ""
    lines = ["  Tool execution (per-run scan detail):"]
    for tool, info in tools.items():
        bits = [f"{info['files_examined']}/{info['files_total']} files"]
        if info.get("rules_applied"):
            bits.append(f"{len(info['rules_applied'])} rule-group(s)")
        if info.get("packs"):
            from core.security.log_sanitisation import (
                sanitise_for_terminal,
            )
            bits.append("packs: " + ", ".join(
                sanitise_for_terminal(str(p), max_len=80)
                for p in info["packs"]))
        # Files with a parse error, or with rules that ran out of time;
        # not failed PACKS, which the ``Coverage:`` block names.
        unfinished = info.get("not_fully_analysed") or files_not_fully_analysed(info)
        if unfinished:
            bits.append(f"{len(unfinished)} file{'s' if len(unfinished) != 1 else ''} not fully analysed")
        from core.security.log_sanitisation import sanitise_for_terminal
        ver = (f" {sanitise_for_terminal(str(info['version']), max_len=40)}"
               if info.get("version") else "")
        lines.append(
            f"    {sanitise_for_terminal(str(tool), max_len=40)}{ver}: "
            f"{', '.join(bits)}")
        if unfinished:
            lines.append(f"      {about_unfinished(unfinished)}")
    missing = detail.get("missing_groups") or []
    if missing:
        lines.append(
            f"    ⚠ {len(missing)} Semgrep policy group(s) not used: "
            f"{', '.join(missing)}")
    return "\n".join(lines)


def _inventory_name_index(inventory_paths: set) -> dict[str, list]:
    """``{basename: [inventory paths]}`` — build ONCE per import batch.

    Every non-exact strategy in :func:`_match_to_inventory` (basename
    and component-aligned suffix) only ever matches paths whose final
    component equals the reported path's — so this index is the
    complete candidate space. Without it each lookup rescanned the
    whole inventory (O(reported × inventory) Path constructions when
    tools report absolute/build-relative paths, the norm for
    gcov/semgrep on large targets).
    """
    idx: dict[str, list] = {}
    for p in inventory_paths:
        idx.setdefault(Path(p).name, []).append(p)
    return idx


def _match_to_inventory(
    path: str,
    inventory_paths: set,
    name_index: dict[str, list] | None = None,
) -> str | None:
    """Try to match a tool-reported path to an inventory path.

    ``name_index`` (from :func:`_inventory_name_index`) makes the
    non-exact strategies O(candidates) instead of O(inventory); callers
    looping many reported paths over one inventory should build it once
    and pass it through.
    """
    if path in inventory_paths:
        return path

    # Strip leading ./ — `lstrip("./")` would strip ANY leading
    # `.` or `/` character (set semantics, not prefix), so:
    #   * `.foo.py` (hidden file) → `foo.py` (wrong inventory key)
    #   * `//abs/path` (double slash from a careless join) → `abs/path`
    #   * `...etc` → `etc`
    # `removeprefix` only strips the literal prefix once.
    stripped = path.removeprefix("./")
    if stripped in inventory_paths:
        return stripped

    name = Path(path).name
    if name_index is not None:
        matches = name_index.get(name, [])
    else:
        matches = [p for p in inventory_paths if Path(p).name == name]

    # Basename-only fallback — RELATIVE, traversal-free paths only.
    # An absolute reported path that isn't a component-aligned suffix
    # of any inventory key (strategy below) lives OUTSIDE the target
    # tree: gcov emits sections for system headers
    # (``/usr/include/zlib.h``), and mapping one onto an unrelated
    # ``src/zlib.h`` just because the basename is unique flipped
    # never-executed target functions runtime-covered. Same for
    # ``../``-traversal paths. In-tree absolute paths are still
    # matched by the suffix strategy (the target-relative key is a
    # '/'-aligned suffix of them by construction).
    is_out_of_tree_shape = (
        Path(path).is_absolute()
        or ".." in Path(path).parts
    )
    if len(matches) == 1 and not is_out_of_tree_shape:
        return matches[0]

    # Try suffix matching (tool may report relative to different root).
    # Pre-fix this used plain `str.endswith` — produced false matches
    # whenever the shorter path's first component happened to be a
    # SUFFIX of a longer path's component (not a separate component):
    #   * `foo.py` matched `src/notfoo.py` (the latter ENDS WITH the
    #     literal string "foo.py").
    #   * `lib/x.py` matched `sublib/x.py` (the latter ends with
    #     "lib/x.py" because "sublib" ends with "lib").
    # Path-component-aware match: the suffix must align on a `/`
    # separator boundary OR equal the whole longer path.
    def _path_suffix_match(longer: str, shorter: str) -> bool:
        if longer == shorter:
            return True
        if not longer.endswith(shorter):
            return False
        # Char immediately preceding the suffix must be a separator
        # so the boundary aligns on a path component.
        return longer[len(longer) - len(shorter) - 1] == "/"

    # A '/'-aligned suffix relation in either direction implies the two
    # final path components are identical, so the same-basename
    # candidate list is the complete search space for this strategy too.
    for inv_path in matches:
        if _path_suffix_match(inv_path, path) or _path_suffix_match(path, inv_path):
            return inv_path

    return None
