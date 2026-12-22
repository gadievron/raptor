"""Original models-config consumption plus deny-only actual-FD retention.

No parsing/permission policy, root authority or generic JSON enrollment is
created here. Consumers keep their schema and models_config_perm behavior.
"""
from pathlib import Path

from core.json import load_json_with_comments


def load_models_config(path):
    """Retain the actual consumed object before the original first payload.

    Ordinary registration uncertainty preserves ordinary JSONC results but
    sticks future launch denial. Protected registration terminals propagate
    through stream retirement, never through an after-read pathname reopen.
    """
    actual_path = Path(path)

    def retain_descriptor(descriptor):
        from core.security.mac_key import _normal_register_consumed_key
        from core.security._journal_refusal import original_journal_protection_check

        with original_journal_protection_check():
            _normal_register_consumed_key(actual_path, descriptor, selected_key=False)

    return load_json_with_comments(
        actual_path, _descriptor_validator=retain_descriptor,
    )
