"""Synthetic Python bindings — fixture for the audit e2e suites.

Never imported by the framework: parsed only (Python call graph and
CFG builder).  resolve_user_file carries a user-controlled-path open()
sink; format_greeting is a sink-free simple subject.
"""

import os


def resolve_user_file(base_dir, name):
    """Resolve a user-supplied file name under base_dir and read it."""
    if not name:
        raise ValueError("empty name")
    candidate = os.path.join(base_dir, name)
    if not os.path.exists(candidate):
        return None
    with open(candidate, encoding="utf-8") as fh:
        return fh.read()


def format_greeting(user):
    """Sink-free helper."""
    if not user:
        return "hello, anonymous"
    return "hello, " + user
