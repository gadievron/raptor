"""Original models-config consumption plus deny-only actual-FD retention.

No parsing/permission policy, root authority or generic JSON enrollment is
created here. Consumers keep their schema and models_config_perm behavior.
"""
import json
from pathlib import Path

from core.json import JsonBudgetExceededError, load_json_with_comments


class UnusableModelsConfigError(RuntimeError, SystemExit):
    """models.json exists, but it cannot be read or is not a list of models.

    Also a ``SystemExit``, so a command that does not handle it ends with the
    message and status 1 instead of a traceback. ``brief`` is one line for a
    command that can go on without a model.
    """

    def __init__(self, message: str, brief: str):
        super().__init__(message)
        self.code = message
        self.brief = brief


class _WrongShape(ValueError):
    """Valid JSON that is not a list of models."""


def _reason(error):
    """Why the file cannot be used, without any text from the file."""
    if isinstance(error, _WrongShape):
        return (str(error), 'It must have the form {"models": [...]} with one {...} '
                "for each model (docs/llm.md has examples).")
    if isinstance(error, json.JSONDecodeError):
        return (f"It is not valid JSON: line {error.lineno}, column {error.colno}.",
                "Correct it there. Often a comma, a quote or a bracket is missing "
                "just before that place, or there is one too many.")
    if isinstance(error, UnicodeDecodeError):
        return "It is not UTF-8 text.", "Save it as UTF-8."
    if isinstance(error, JsonBudgetExceededError):
        return "It is too large.", "Put only the list of models into it."
    if isinstance(error, OSError):
        return (f"It cannot be read ({error.strerror or type(error).__name__}).",
                "Make it readable for your account.")
    return "It is not a file with valid JSON.", "Correct it (docs/llm.md has examples)."


def refuse_models_config(path, error):
    """Stop instead of using a model that the operator did not choose."""
    from core.security.log_sanitisation import escape_nonprintable

    reason, remedy = _reason(error)
    first = f"RAPTOR cannot use models.json: {escape_nonprintable(str(path))}"
    # Without the cause: its text can quote the file.
    raise UnusableModelsConfigError(
        f"{first} - {reason} {remedy} "
        "Until then no model is used, because RAPTOR cannot tell which one you chose. "
        "If you do not need the file, rename it.",
        f"{first} - {reason} {remedy}") from None


def model_entries(path, data):
    """The entries of a parsed models.json; none if it is empty.

    Anything that is not a list of objects raises UnusableModelsConfigError.
    """
    wrong = ""
    if isinstance(data, dict) and data:
        if "models" not in data:
            wrong = '"models" is missing.'
        else:
            data = data["models"]
            if not isinstance(data, list):
                wrong = '"models" is not a list.'
    elif not isinstance(data, (dict, list)):
        wrong = "It is neither an object nor a list."
    if not wrong:
        for number, entry in enumerate(data, 1):
            if not isinstance(entry, dict):
                wrong = f"Entry {number} is not an object."
                break
    if wrong:
        refuse_models_config(path, _WrongShape(wrong))
    return list(data)


def load_models_config(path):
    """Retain the actual consumed object before the original first payload.

    Ordinary registration uncertainty preserves ordinary JSONC results but
    sticks future launch denial. Protected registration terminals propagate
    through stream retirement, never through an after-read pathname reopen.
    A file that cannot be read or parsed raises UnusableModelsConfigError.
    """
    actual_path = Path(path)

    def retain_descriptor(descriptor):
        from core.security.mac_key import _normal_register_consumed_key
        from core.security._journal_refusal import original_journal_protection_check

        with original_journal_protection_check():
            _normal_register_consumed_key(actual_path, descriptor, selected_key=False)

    return load_json_with_comments(
        actual_path, _descriptor_validator=retain_descriptor,
        on_error=lambda error: refuse_models_config(actual_path, error),
    )
