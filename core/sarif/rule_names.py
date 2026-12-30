"""Names and places of rules without the folder they were loaded from.

Semgrep puts the folder of a rule file in front of the rule's id, so
``/home/me/raptor/engine/semgrep/rules/crypto/weak.yaml`` gives
``home.me.raptor.engine.semgrep.rules.crypto.<id>``. Reports, stored findings
and questions to a model must not carry the account name or the install path.
RAPTOR's own rules are named from ``engine.semgrep.rules.`` on. Rules from other
folders get ``extra.``, a short hash of the folder and their place in it. The
hash keeps equal names from different folders apart: trust and pins in the
scorecard belong to a rule name and are shared by all projects. Paths of rule
files in the messages of a tool are shortened as well.
"""

from __future__ import annotations

import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from core.config import RaptorConfig

OWN_RULES = "engine.semgrep.rules."

_NAME = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-](?:[A-Za-z0-9._-]*[A-Za-z0-9_-])?")
_NAME_KEYS = frozenset({"check_id", "rule_id", "ruleId"})
#: Places and quoted source text. They are evidence and stay as they are.
_KEEP = frozenset({"uri", "path", "snippet", "contextRegion", "lines", "abstract_content"})
#: Written by the author of a rule: what looks like a rule name there is not Semgrep's.
_AUTHORED = frozenset({"metadata", "properties"})


def dotted_folder(folder: Path) -> str:
    """The text Semgrep makes from *folder*, including the last dot."""
    text = ".".join(folder.parts).lstrip("./")
    text = re.sub(r"[^A-Za-z0-9._-]", "", text)
    return f"{text}." if text else ""


@lru_cache(maxsize=8)
def _install_folders(root: Path) -> tuple[str, ...]:
    return tuple(dict.fromkeys(dotted_folder(folder) for folder in (root, root.resolve())))


def current_rule_name(name: str) -> str:
    """Name of one of RAPTOR's own rules without this installation's folder.

    Other names come back unchanged, also those from another installation.
    """
    for folder in _install_folders(Path(RaptorConfig.REPO_ROOT)):
        if folder and name.startswith(folder + OWN_RULES):
            return name[len(folder):]
    return name


def names_with_folder(name: str) -> tuple[str, ...]:
    """The current name, then the longer names this installation may have stored."""
    short = current_rule_name(name)
    if not short.startswith(OWN_RULES):
        return (short,)
    return tuple(dict.fromkeys((short, name, *(
        folder + short for folder in _install_folders(Path(RaptorConfig.REPO_ROOT))))))


def _rules_folder(config: str) -> Path | None:
    """Folder of a local rule file or folder; None for rules that Semgrep fetches."""
    path = Path(config)
    if config.startswith(("p/", "category/")) or not (path.is_absolute() or path.exists()):
        return None  # such as "auto" or a URL: the name does not depend on this machine
    path = path.absolute()
    return path if path.is_dir() else path.parent


def is_own_rules(config: str) -> bool:
    """Whether the rules lie in this installation's own rules folder."""
    folder = _rules_folder(config)
    return folder is not None and folder.resolve().is_relative_to(
        Path(RaptorConfig.SEMGREP_RULES_DIR).resolve())


def rule_prefix(config: str) -> str:
    """What stands before the names of rules from *config* instead of their folder."""
    folder = _rules_folder(config)
    if folder is None:
        return ""
    folder = folder.resolve()
    if is_own_rules(config):
        inner = folder.relative_to(Path(RaptorConfig.SEMGREP_RULES_DIR).resolve())
        return OWN_RULES + dotted_folder(inner)
    digest = hashlib.sha256(str(folder).encode("utf-8", "surrogateescape")).hexdigest()
    return f"extra.{digest[:12]}."


def rule_folders(config: str) -> list[str]:
    """Dotted folders that Semgrep may put before names from *config*, longest first."""
    folder = _rules_folder(config)
    if folder is None:
        return []
    return sorted({dotted_folder(place) for place in (folder, folder.resolve())} - {""},
                  key=len, reverse=True)


def _path_changes(rules: tuple[str, ...]) -> list[tuple[str, re.Pattern[str], str]]:
    """Text to look for first, pattern and replacement for each rules folder or file."""
    root = Path(RaptorConfig.REPO_ROOT)
    changes = [(folder, re.compile(rf"(?<![\w.-]){re.escape(folder)}/(?=engine/)"), "")
               for folder in dict.fromkeys((str(root), str(root.resolve())))]
    for rule in rules:
        if not rule or rule.startswith(("p/", "category/")):
            continue
        path = Path(rule).absolute()
        try:
            for place in dict.fromkeys((path, path.resolve())):
                start = rf"(?<![\w.-]){re.escape(str(place))}"
                changes.append(
                    (str(place), re.compile(
                        start + r"/(?=[^\s\"':]*?\.(?:ya?ml|json|cocci)\b)"), "")
                    if place.is_dir() else
                    (str(place), re.compile(start + r"(?![\w-])"), path.name))
        except (OSError, RuntimeError):
            continue
    return changes


def _apply(text: str, changes: list[tuple[str, re.Pattern[str], str]]) -> str:
    for place, pattern, name in changes:
        if place in text:
            text = pattern.sub(name.replace("\\", r"\\"), text)
    return text


def shorten_rule_paths(text: str, *rules: str) -> str:
    """Take the install folder out of paths of rule files in a message.

    *rules* are the rule files or folders that were used. Other paths, such as
    those of the scanned files, stay as they are.
    """
    return _apply(text, _path_changes(rules))


def _shorten_messages(value: Any, changes: list[tuple[str, re.Pattern[str], str]]) -> Any:
    if isinstance(value, dict):
        return {key: item if key in _KEEP else _shorten_messages(item, changes)
                for key, item in value.items()}
    if isinstance(value, list):
        return [_shorten_messages(item, changes) for item in value]
    return _apply(value, changes) if isinstance(value, str) else value


def _shorten_diagnostics(
    document: Any, changes: list[tuple[str, re.Pattern[str], str]],
) -> bool:
    """Shorten the tool's own messages, not its findings; tell if one changed."""
    if not isinstance(document, dict):
        return False
    runs = document.get("runs")
    places = [(document, "errors")]
    for run in runs if isinstance(runs, list) else ():
        invocations = run.get("invocations") if isinstance(run, dict) else None
        for item in invocations if isinstance(invocations, list) else ():
            if isinstance(item, dict):
                places += [(item, "toolExecutionNotifications"),
                           (item, "toolConfigurationNotifications")]
    changed = False
    for owner, key in places:
        if key in owner:
            short = _shorten_messages(owner[key], changes)
            changed |= short != owner[key]
            owner[key] = short
    return changed


def shorten_rule_names(report: str, config: str) -> str:
    """Take the rules folder out of rule names and messages in a SARIF or JSON report.

    A report that is not JSON comes back unchanged: its reader refuses it.
    """
    config = str(config)
    try:
        folders, prefix, own = rule_folders(config), rule_prefix(config), is_own_rules(config)
    except (OSError, RuntimeError):
        return report
    changes = _path_changes((config,))
    if not prefix and not any(place in report for place, _pattern, _name in changes):
        return report
    try:
        document = json.loads(report)
    except (ValueError, RecursionError):
        return report

    names: dict[str, str] = {}
    starts: set[str] = set()  # one of them is in every text that needs a change

    def note(name: Any) -> None:
        if not isinstance(name, str) or name in names:
            return
        if own:
            short = current_rule_name(name)
            start = name.removesuffix(short)
        elif not prefix or name.startswith(prefix):
            return
        else:
            folder = next((item for item in folders if name.startswith(item)), "")
            short = prefix + name[len(folder):]
            start = folder or name
        if short != name:
            names[name] = short
            starts.add(start)

    def collect(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if key in _KEEP or key in _AUTHORED:
                    continue
                if key in _NAME_KEYS:
                    note(item)
                elif key == "rules" and isinstance(item, list):
                    for rule in item:
                        note(rule.get("id") if isinstance(rule, dict) else rule)
                elif key == "rule" and isinstance(item, dict):
                    note(item.get("id"))
                collect(item)
        elif isinstance(value, list):
            for item in value:
                collect(item)

    def replace(value: Any) -> Any:
        if isinstance(value, dict):
            return {key: item if key in _KEEP else replace(item) for key, item in value.items()}
        if isinstance(value, list):
            return [replace(item) for item in value]
        if isinstance(value, str) and value:
            if value in names:
                return names[value]
            if any(start in value for start in starts):
                return _NAME.sub(lambda match: names.get(match[0], match[0]), value)
        return value

    try:
        collect(document)
        if not _shorten_diagnostics(document, changes) and not names:
            return report
        shortened = json.dumps(replace(document), ensure_ascii=False)
        shortened.encode("utf-8")
    except RecursionError:
        return report
    except UnicodeEncodeError:
        return json.dumps(replace(document))
    return shortened
