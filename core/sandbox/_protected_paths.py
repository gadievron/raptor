"""Parent-side paths whose contents read-restricted children do not need."""

from __future__ import annotations

import logging
import os


def models_config_read_paths() -> tuple[str, ...]:
    """Snapshot the active config's spellings before changing child HOME/env.

    Resolve location only: never open the configuration or discover models.
    The LLM resolver remains the authority for RAPTOR_CONFIG and the default.
    Backends without an overriding read denial retain their existing policy.
    """
    from core.llm.detection import _models_config_path

    try:
        path = _models_config_path()
        lexical = os.path.abspath(os.environ.get("RAPTOR_CONFIG") or os.fspath(path))
        resolved = os.path.realpath(path)
    except (OSError, RuntimeError, ValueError):
        logging.getLogger(__name__).warning(
            "Sandbox: models config path could not be resolved; existing read policy retained"
        )
        return ()
    return tuple(dict.fromkeys((lexical, resolved)))
