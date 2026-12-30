"""One line about pins that no longer match because a rule name became shorter."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from core.json import load_json, save_json
from core.logging import get_logger
from core.sarif.rule_names import current_rule_name, is_own_rules, rule_folders, rule_prefix
from core.security.log_sanitisation import sanitise_for_terminal

from .paths import default_scorecard_path

logger = get_logger()

_MAX_BYTES = 64 * 1024 * 1024
_CONSUMER = "agentic:"


def _told_path(scorecard: Path) -> Path:
    return scorecard.with_name(scorecard.name + ".renamed-pins")


def lost_pins_note(configs: Iterable[str], scorecard: Path | None = None) -> str:
    """Name the pins stored for rules of *configs* under their longer names.

    Empty if there are none, or if each of them was named before. The scorecard
    is only read, without its key: the text is information and grants no trust.
    """
    path = scorecard or default_scorecard_path()
    folders = [(folder, rule_prefix(config)) for config in map(str, configs)
               if not is_own_rules(config) for folder in rule_folders(config)]
    if not folders:
        return ""
    data = load_json(path, max_bytes=_MAX_BYTES)
    models = data.get("models") if isinstance(data, dict) else None
    if not isinstance(models, dict):
        return ""
    known = load_json(_told_path(path), max_bytes=_MAX_BYTES)
    told = {item for item in known if isinstance(item, str)} if isinstance(known, list) else set()
    lost: dict[str, str] = {}
    for model, cells in models.items():
        for stored, cell in cells.items() if isinstance(cells, dict) else ():
            name = stored.removeprefix(_CONSUMER)
            if (name == stored or not isinstance(cell, dict)
                    or cell.get("policy_override", "auto") == "auto"
                    or current_rule_name(name) != name or f"{model} {stored}" in told):
                continue
            folder, prefix = next((item for item in folders if name.startswith(item[0])), ("", ""))
            if folder and len(name) > len(folder):
                lost[f"{model} {stored}"] = (
                    f"{_CONSUMER}{prefix}{sanitise_for_terminal(name[len(folder):], max_len=200)} "
                    f"({sanitise_for_terminal(model, max_len=80)})")
    if not lost:
        return ""
    try:
        save_json(_told_path(path), sorted(told | set(lost)))
    except OSError as exc:
        logger.debug("Cannot note that lost pins were named: %s", exc)
    return ("Scorecard: rules from --extra-config now have other names, so these pins no longer "
            f"apply: {', '.join(lost.values())}. "
            "Set them again with libexec/raptor-llm-scorecard pin.")
