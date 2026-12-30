"""The source files that a scan did not look at, and why.

RAPTOR walks the project itself and compares it with the files that the
scanners report. A file that no scanner names is therefore noticed even if no
scanner says that it left it out. Nothing here changes what is scanned.
"""
from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from core.inventory.languages import RECORD_ONLY_EXTENSIONS, detect_language
from core.paths import to_repo_relative
from core.security.log_sanitisation import sanitise_excerpt, sanitise_for_terminal

#: The full list, beside scan_metrics.json. It stays when the scan is finished.
LIST_NAME = "files-not-scanned.txt"

NOTHING_TO_SCAN = "Nothing was scanned: there is no source code in this folder."

TOO_LARGE, UNREADABLE, FAILED, LEFT_OUT, GENERATED, NO_RULE, NOT_READ, IGNORED, LOCKED_FOLDER, OTHER = (
    "too_large", "unreadable", "failed", "left_out_folder", "generated", "no_rule", "not_read", "ignored",
    "locked_folder", "other")

_IN_THE_LIST = {
    TOO_LARGE: "larger than Semgrep's limit of 1 MB",
    UNREADABLE: "could not be read",
    FAILED: "the analysis failed, ran out of time or memory, or covers only a part",
    LEFT_OUT: "in a folder for dependencies or build results",
    GENERATED: "a generated or minified file",
    NO_RULE: "no rule of this scan is for this file",
    NOT_READ: "CodeQL has not read it",
    IGNORED: "an ignore file of the project names it",
    LOCKED_FOLDER: "a folder that could not be read",
    OTHER: "Semgrep left it out for another reason",
}

#: What Semgrep calls a reason. Any other name counts as OTHER.
_SEMGREP_REASONS = {
    "exceeded_size_limit": TOO_LARGE, "insufficient_permissions": UNREADABLE,
    "analysis_failed_parser_or_internal_error": FAILED, "too_many_matches": FAILED,
    "wrong_language": NO_RULE, "irrelevant_rule": NO_RULE,
    "excluded_by_config": NO_RULE, "minified": GENERATED, "semgrepignore_patterns_match": IGNORED, "gitignore_patterns_match": IGNORED,
}

#: No programs, but files that rules are written for.
_CONFIGURATION = frozenset({
    ".yaml", ".yml", ".json", ".toml", ".xml", ".html", ".htm", ".tf", ".hcl", ".properties", ".ini", ".cfg",
    ".conf", ".env", ".vue", ".svelte", ".jsp", ".erb", ".ex", ".exs", ".clj", ".jl", ".dart", ".r", ".ml",
    ".sql", ".ps1", ".tpl", ".gradle", ".jsonnet", ".cls", ".apex", ".el", ".lisp", ".scm"})

_MAX_ENTRIES = 500_000
_SHOWN = 5


def _is_source(name: str) -> bool:
    if os.path.splitext(name)[1].lower() in _CONFIGURATION:
        return False
    return detect_language(name) is not None or os.path.splitext(name)[1].lower() in RECORD_ONLY_EXTENSIONS


def _is_configuration(name: str) -> bool:
    base = os.path.basename(name).lower()
    return os.path.splitext(base)[1] in _CONFIGURATION or base.startswith((".env", "dockerfile", "makefile"))


def _source_files(target: Path) -> tuple[list[str], list[str], bool]:
    """(source files below *target*, folders that cannot be read, whether everything was counted)."""
    found: list[str] = []
    locked: list[str] = []

    def refused(error: OSError) -> None:
        locked.append(os.path.relpath(os.fsdecode(error.filename or target), target) + "/")

    entries = 0
    for folder, folders, names in os.walk(target, onerror=refused):
        folders[:] = sorted(name for name in folders if name != ".git")
        entries += len(folders) + len(names)
        for name in names:
            path = os.path.join(folder, name)
            if _is_source(name) and not os.path.islink(path):
                found.append(os.path.relpath(path, target))
        if entries > _MAX_ENTRIES:
            return sorted(found), sorted(locked), False
    return sorted(found), sorted(locked), True


def _grouped(rows: Iterable[tuple[str, str]], left_out: frozenset[str]) -> dict[str, dict[str, Any]]:
    """Number and first names for each reason; whole folders are named as such."""
    groups: dict[str, dict[str, Any]] = {}
    for why, path in rows:
        group = groups.setdefault(why, {"files": 0, "names": []})
        group["files"] += 1
        folder = _left_out_folder(path, left_out) if why == LEFT_OUT else ""
        if folder:
            counts = group.setdefault("folders", {})
            counts[folder] = counts.get(folder, 0) + 1
        elif len(group["names"]) < _SHOWN:
            group["names"].append(path)
    for group in groups.values():
        if "folders" in group:
            counts = group["folders"]
            group["folder_count"] = len(counts)
            group["folders"] = dict(sorted(counts.items(), key=lambda row: (-row[1], row[0]))[:_SHOWN])
    return groups


def _folder_names(patterns: Iterable[str]) -> frozenset[str]:
    return frozenset(name.rstrip("/") for name in patterns if name.endswith("/"))


def _left_out_folder(path: str, left_out: frozenset[str]) -> str:
    parts = path.split("/")
    for depth, part in enumerate(parts[:-1], 1):
        if part in left_out:
            return "/".join(parts[:depth]) + "/"
    return ""


def _reason(path: str, skipped: Mapping[str, str], left_out: frozenset[str], otherwise: str) -> str:
    if _left_out_folder(path, left_out):
        return LEFT_OUT
    parts = path.split("/")
    for depth in range(len(parts), 0, -1):
        said = skipped.get("/".join(parts[:depth]))
        if said == "cli_exclude_flags_match":
            return GENERATED
        if said is not None:
            return _SEMGREP_REASONS.get(said, OTHER)
    return otherwise


def survey(target: Path, examined: Iterable[str], skipped: Mapping[str, str], failed: Iterable[str],
           left_out_patterns: Iterable[str], otherwise: str = NO_RULE, few_rules: Iterable[str] = (),
           ) -> tuple[dict[str, Any], list[tuple[str, str]]]:
    """(entry ``not_scanned`` for the metrics, every (reason, file)).

    *examined* are the files that any scanner has read, *skipped* gives
    Semgrep's reason for a file or folder, and *failed* are files that were
    read without a complete result. *otherwise* is the reason if none is known.
    *few_rules* are files that only a scanner with a few special rules has read:
    they were scanned, but a reason that Semgrep gives for them still counts.
    """
    def relative(path: str) -> str | None:
        inside = to_repo_relative(path, target, outside_root="relative")
        return to_repo_relative(inside, target) if inside is not None else None

    seen = {path for path in map(relative, examined) if path is not None}
    partly = {path for path in map(relative, few_rules) if path is not None} - seen
    reasons = {path: why for name, why in skipped.items() if (path := relative(name)) is not None}
    broken = {path for path in map(relative, failed) if path is not None}
    folders = _folder_names(left_out_patterns)
    files, locked, all_counted = _source_files(target)

    rows = [(FAILED if path in broken else _reason(path, reasons, folders, otherwise), path)
            for path in files if path in broken or path not in seen]
    rows = [(why, path) for why, path in rows if why != otherwise or path not in partly]
    rows += [(LOCKED_FOLDER, path) for path in locked if not _left_out_folder(path, folders)]
    return {
        "source_files": len(files),
        "all_counted": all_counted,
        "nothing_scanned": not any(_is_source(path) or _is_configuration(path) for path in seen | partly),
        "groups": _grouped(rows, folders),
    }, rows


def with_other_scanner(entry: dict[str, Any], folder: Path, examined: Iterable[str],
                       left_out_patterns: Iterable[str]) -> dict[str, Any]:
    """*entry* and its list in *folder*, without the files that another scanner has read."""
    try:
        lines = (folder / LIST_NAME).read_text(encoding="utf-8").splitlines()[1:] if entry.get("list") else []
    except OSError:
        return entry
    seen = set(examined)
    reasons = {text: why for why, text in _IN_THE_LIST.items()}
    rows = [(reasons[text], path) for text, _tab, path in (line.partition("\t") for line in lines) if text in reasons]
    left = [(why, path) for why, path in rows if why == FAILED or path not in seen]
    if len(left) == len(rows):
        return entry
    return {**entry, "nothing_scanned": False, "groups": _grouped(left, _folder_names(left_out_patterns)),
            "list": write_list(folder, left)}


def write_list(folder: Path, rows: list[tuple[str, str]]) -> str:
    """Write the full list and return its name, or ``""`` if there is nothing to list."""
    path = folder / LIST_NAME
    path.unlink(missing_ok=True)  # that of an earlier scan
    if not rows:
        return ""
    lines = [f"{_IN_THE_LIST[why]}\t{sanitise_for_terminal(path, max_len=4096)}" for why, path in sorted(rows)]
    path.write_text("\n".join(["reason\tfile", *lines, ""]), encoding="utf-8")
    return LIST_NAME


def _named(names: object, more_than: int) -> str:
    shown = [sanitise_excerpt(str(name)) for name in names] if isinstance(names, list) else []
    rest = more_than - len(shown)
    return ", ".join(shown) + (f" and {rest} more" if rest > 0 else "")


def _files(number: int) -> str:
    return f"{number} source file{'' if number == 1 else 's'}"


def _was(number: int) -> str:
    return "was" if number == 1 else "were"


def nothing_scanned(metrics: Mapping[str, Any]) -> bool:
    entry = metrics.get("not_scanned")
    return isinstance(entry, dict) and entry.get("nothing_scanned") is True


def nothing_to_scan(metrics: Mapping[str, Any]) -> bool:
    """The folder has no source code at all, and all of it could be read."""
    if not nothing_scanned(metrics):
        return False
    entry = metrics["not_scanned"]
    return entry.get("source_files") == 0 and LOCKED_FOLDER not in (entry.get("groups") or {})


def failed_names(metrics: Mapping[str, Any]) -> str:
    """The first files whose analysis is not complete."""
    entry = metrics.get("not_scanned")
    groups = entry.get("groups") if isinstance(entry, dict) else None
    group = groups.get(FAILED) if isinstance(groups, dict) else None
    if not isinstance(group, dict) or type(group.get("files")) is not int:
        return ""
    return _named(group.get("names"), group["files"])


HOW_TO = 'See "What a scan leaves out" in docs/static-analysis.md for the ways to scan such files.'


def sentences(metrics: Mapping[str, Any]) -> tuple[list[tuple[str, str]], list[str]]:
    """(what a user expects but the scan missed, as (sentence, next step); what it leaves out as a rule)."""
    entry = metrics.get("not_scanned")
    if isinstance(entry, dict) and entry.get("unknown"):
        return [("RAPTOR could not compare the scanned files with the files of the project, so files may be missing.",
                 "See the messages of the scan above.")], []
    if not isinstance(entry, dict) or not isinstance(entry.get("groups"), dict):
        return [], []
    missed: list[tuple[str, str]] = []
    left_out: list[str] = []
    at_least = "" if entry.get("all_counted") is not False else "at least "
    groups = {why: group for why, group in entry["groups"].items()
              if isinstance(group, dict) and type(group.get("files")) is int and group["files"] > 0}
    if entry.get("nothing_scanned"):
        if nothing_to_scan(metrics):
            return [(NOTHING_TO_SCAN, "Check the path given with --repo.")], []
        if not entry.get("source_files"):
            missed.append(("Nothing was scanned: there is no source code in the folders that could be read.", ""))
        else:
            missed.append((f"Nothing was scanned: the folder has {at_least}{_files(entry['source_files'])}, "
                           "but no scanner looked at any.", "" if TOO_LARGE in groups else HOW_TO))
    for why, because in ((TOO_LARGE, "larger than Semgrep's limit of 1 MB"), (UNREADABLE, "not readable"),
                         (IGNORED, "named in an ignore file of the project"),
                         (OTHER, "left out by Semgrep for another reason")):
        if why in groups:
            number = groups[why]["files"]
            missed.append((f"{at_least}{_files(number)} {_was(number)} not scanned, because "
                           f"{'it is' if number == 1 else 'they are'} {because}: "
                           f"{_named(groups[why].get('names'), number)}.", {TOO_LARGE: HOW_TO, IGNORED: "Update Semgrep: newer versions scan such files, too."}.get(why, "")))
    if LOCKED_FOLDER in groups:
        number = groups[LOCKED_FOLDER]["files"]
        what = (f"{at_least}{number} folder{'' if number == 1 else 's'} could not be read, so nothing in "
                f"{'it' if number == 1 else 'them'} was scanned: {_named(groups[LOCKED_FOLDER].get('names'), number)}.")
        if entry.get("scanner") == "CodeQL":
            left_out.append(what)
        else:
            missed.append((what, "Give your user account read access to the folder, then scan again."))
    if LEFT_OUT in groups:
        group = groups[LEFT_OUT]
        folders = group.get("folders")
        named = [f"{name} ({count})" for name, count in folders.items()] if isinstance(folders, dict) else []
        count = group.get("folder_count")
        left_out.append(f"{at_least}{_files(group['files'])} in folders for dependencies or build results "
                        f"{_was(group['files'])} not scanned: "
                        f"{_named(named, count if type(count) is int else len(named))}. "
                        "To scan such a folder, give its path with --repo.")
    if GENERATED in groups:
        number = groups[GENERATED]["files"]
        left_out.append(f"{at_least}{number} generated or minified file{'' if number == 1 else 's'} "
                        f"{_was(number)} not scanned: {_named(groups[GENERATED].get('names'), number)}.")
    if NO_RULE in groups:
        number = groups[NO_RULE]["files"]
        left_out.append(f"{at_least}{_files(number)} {_was(number)} not scanned, because no rule of this scan is for "
                        f"{'it' if number == 1 else 'them'}: {_named(groups[NO_RULE].get('names'), number)}.")
    if entry.get("scanner") == "CodeQL" and FAILED in groups:
        number = groups[FAILED]["files"]
        left_out.append(f"{at_least}{_files(number)} {_was(number)} analysed only in part by CodeQL: "
                        f"{_named(groups[FAILED].get('names'), number)}.")
    if NOT_READ in groups:
        number = groups[NOT_READ]["files"]
        left_out.append(f"{at_least}{_files(number)} {_was(number)} not read by CodeQL: "
                        f"{_named(groups[NOT_READ].get('names'), number)}. It reads the languages that it supports, "
                        "and in C and C++ only what the build uses.")
    listed = entry.get("list")
    if isinstance(listed, str) and listed and (missed or left_out):
        left_out.append(f"The full list is in the output folder: {sanitise_excerpt(listed, max_len=400)}.")
    return [(text[0].upper() + text[1:], step) for text, step in missed], [text[0].upper() + text[1:] for text in left_out]


__all__ = ["HOW_TO", "LIST_NAME", "NOTHING_TO_SCAN", "NOT_READ", "failed_names", "nothing_scanned", "nothing_to_scan", "sentences",
           "survey", "with_other_scanner", "write_list"]
