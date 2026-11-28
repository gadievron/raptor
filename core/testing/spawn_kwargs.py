"""Call-shaping helper for tests that drive a spawn backend directly.

Both ``core.sandbox._spawn.run_sandboxed`` (Linux) and
``core.sandbox._macos_spawn.run_sandboxed`` (Darwin) make their
security-critical keyword arguments REQUIRED — a direct caller that
forgets ``block_network`` must get a loud TypeError, never a silent
unconfined run.  Backend-level tests, however, usually exercise ONE
mechanism (descendant sweep, grant pinning, audit streaming, ...) and
have no opinion about the other twelve security kwargs.  This helper
lets those tests stay focused without re-opening the fail-open hole:
every security kwarg is still passed explicitly at the call site —
the values are just centralised here.

The floor values are the backend's historical defaults (everything
off/None), NOT a hardened posture: backend tests assert the behaviour
of the mechanism under test, and silently flipping e.g.
``block_network`` to True underneath them would change what their
fake sandbox-exec scripts observe.  Tests that DO care about a
security kwarg override it in the call.
"""

from typing import Any

#: The security-critical kwargs both backends require, mapped to the
#: permissive values backend tests historically ran under.  Keep this
#: in lockstep with the required (default-less) keyword-only block of
#: both ``run_sandboxed`` signatures — the parity test
#: (core/sandbox/tests/test_run_sandboxed_signature_parity.py) pins
#: the signatures themselves.
SECURITY_KWARG_FLOOR: dict[str, Any] = {
    "target": None,
    "output": None,
    "block_network": False,
    "nproc_limit": None,
    "limits": None,
    "writable_paths": None,
    "readable_paths": None,
    "allowed_tcp_ports": None,
    "seccomp_profile": None,
    "seccomp_block_udp": False,
    "env": None,
    "cwd": None,
    "timeout": None,
}


def spawn_kwargs(**overrides: Any) -> dict[str, Any]:
    """Keyword set for a direct ``run_sandboxed`` backend call.

    Returns the security-kwarg floor with ``overrides`` applied on
    top; non-security kwargs (``audit_mode=...``, ``stdin=...``) pass
    through untouched.  Usage::

        r = _macos_spawn.run_sandboxed(
            ["/usr/bin/true"], **spawn_kwargs(env={}, output=str(out)))
    """
    kwargs = dict(SECURITY_KWARG_FLOOR)
    kwargs.update(overrides)
    return kwargs
