"""Shared fixtures for synthetic replay tests."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest


@pytest.fixture(scope="module")
def replay_eval():
    """Use the public diagnostic helpers through their normal module identity."""
    previous_path = sys.path
    try:
        sys.path = [str(Path(__file__).resolve().parent), *previous_path]
        import replay_eval as module

        expected_source = Path(__file__).with_name("replay_eval.py").resolve()
        if module.__file__ is None or Path(module.__file__).resolve() != expected_source:
            raise ImportError("replay_eval resolved outside the repository")
        if (module.__spec__ is None or module.__spec__.origin is None
                or Path(module.__spec__.origin).resolve() != expected_source):
            raise ImportError("replay_eval has a foreign import origin")
    finally:
        sys.path = previous_path
    return module
