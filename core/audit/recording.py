"""An audit accepts only the ordinary model client, so its calls cannot be recorded."""
from __future__ import annotations

import os
import sys


def refuse_recording() -> bool:
    """Say that an audit cannot be recorded or replayed, if that is asked for."""
    if not os.environ.get("RAPTOR_LLM_TRANSCRIPT", "").strip():
        return False
    print("error: RAPTOR cannot record or replay the model calls of an audit. No model was asked "
          "and nothing was changed. Run the same command without RAPTOR_LLM_TRANSCRIPT.",
          file=sys.stderr)
    return True
