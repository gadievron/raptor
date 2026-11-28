"""Contract tests for the narrowed probe exception handling in checks.

The web checks used to wrap entire probe bodies — response parsing and
``self._result(...)`` finding construction included — in broad
``except Exception`` handlers, making every check FAIL OPEN: a parse
error or a bug in finding construction read as a silent clean pass.
The contract now is TRANSPORT-ONLY swallows: only the transport call is
guarded, and only with the transport exception class
(``requests.RequestException``); everything else propagates out of
``run()`` so the scanner records a crashed check into the scan summary.

Hermetic: AST inspection plus fake clients only — no network.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
import requests

from packages.web.tests.test_check_oracles import FakeClient, FakeResponse

_CHECKS_DIR = Path(__file__).resolve().parents[1] / "checks"


# -- AST contract: no broad except may wrap finding construction ---------------


def _broad_excepts_wrapping_result(path: Path) -> list[str]:
    """``file:lineno`` for every broad ``except Exception`` try whose
    body constructs findings via ``self._result(...)``."""
    tree = ast.parse(path.read_text())
    sites: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Try):
            continue
        broad = any(
            (h.type is not None and isinstance(h.type, ast.Name)
             and h.type.id == "Exception")
            or (isinstance(h.type, ast.Tuple) and any(
                isinstance(e, ast.Name) and e.id == "Exception"
                for e in h.type.elts))
            for h in node.handlers
        )
        if not broad:
            continue
        for sub in ast.walk(ast.Module(body=node.body, type_ignores=[])):
            if isinstance(sub, ast.Attribute) and sub.attr == "_result":
                sites.append(f"{path.name}:{node.lineno}")
                break
    return sites


def test_no_broad_except_wraps_finding_construction():
    """A broad swallow around ``self._result`` turns parse errors and
    construction bugs into silent clean passes — none may exist."""
    offenders: list[str] = []
    check_files = sorted(_CHECKS_DIR.glob("*.py"))
    assert check_files, f"no check modules found under {_CHECKS_DIR}"
    for path in check_files:
        offenders.extend(_broad_excepts_wrapping_result(path))
    assert offenders == [], (
        "broad 'except Exception' wraps self._result() finding "
        f"construction (fail-open swallow): {offenders}"
    )


# -- Runtime contract on a representative restructured check -------------------
# information.StackTraceCheck: the guard covers ONLY client.get; body
# access and pattern matching run outside it.


class _ExplodingBodyResponse:
    """Response whose body access raises — the hostile-parse leg."""

    status_code = 200
    headers: dict = {}

    @property
    def text(self) -> str:
        raise ValueError("undecodable body")

    @property
    def content(self) -> bytes:
        raise ValueError("undecodable body")


def test_non_transport_error_propagates_out_of_run():
    """A parse/decode error on the response body must PROPAGATE so the
    scanner records a crashed check (check_failures), never a clean
    pass."""
    from packages.web.checks.information import StackTraceCheck

    def handler(method, path, **_kw):
        return _ExplodingBodyResponse()

    with pytest.raises(ValueError):
        StackTraceCheck().run(FakeClient(handler), "https://t.example")


def test_transport_error_is_swallowed_and_check_skips():
    """Transport failures keep the historical per-probe skip (the
    client counts them for the degradation summary): no findings, no
    crash."""
    from packages.web.checks.information import StackTraceCheck

    def handler(method, path, **_kw):
        raise requests.ConnectionError("target died")

    assert StackTraceCheck().run(
        FakeClient(handler), "https://t.example",
    ) == []


def test_true_positive_still_detected_with_narrowed_guard():
    """Sanity: the narrowed structure still returns the finding on the
    real signal (the restructure moved code, not the oracle)."""
    from packages.web.checks.information import StackTraceCheck

    def handler(method, path, **_kw):
        return FakeResponse(
            500, "Traceback (most recent call last):\n  File ...",
        )

    findings = StackTraceCheck().run(FakeClient(handler), "https://t.example")
    assert len(findings) == 1
    assert findings[0].passed is False
