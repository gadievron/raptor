"""Refuse connections from tests to public model providers.

The root conftest registers this plugin for every session. Looking up or
connecting to a provider's address raises ``ProviderAccessBlocked`` before
anything is sent, and the test that tried it fails even when the code under
test swallows the error. ``RAPTOR_TEST_LIVE_LLM=1`` turns it off.

It covers Python code in the pytest process and in processes forked from it.
A separately started program is not covered; ``llm_hosts_tripwire`` watches
those in CI.
"""

from __future__ import annotations

import ast
from collections.abc import Generator
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

import pytest

_REPO = Path(__file__).resolve().parents[2]
_ALWAYS = frozenset({"api.anthropic.com", "aiplatform.googleapis.com"})
# Providers with one address per region or customer.
_REGIONAL = re.compile(
    r"bedrock[a-z-]*\.[a-z0-9-]+\.(amazonaws\.com(\.cn)?|api\.aws)"
    r"|[a-z0-9-]+-aiplatform\.googleapis\.com"
    r"|[a-z0-9-]+\.openai\.azure\.com")
_LOOKUPS = frozenset({"socket.getaddrinfo", "socket.gethostbyname"})
_hosts: frozenset[str] = frozenset()
_installed = False
_attempts: list[str] = []


class ProviderAccessBlocked(ConnectionError):
    """A test tried to reach a public model provider."""


def provider_hosts(repo: Path = _REPO) -> frozenset[str]:
    """Addresses of the providers and brokers that RAPTOR knows."""
    urls: list[str] = []
    source = ast.parse((repo / "core/llm/model_data.py").read_text(encoding="utf-8"))
    for node in source.body:
        targets = (node.targets if isinstance(node, ast.Assign)
                   else [node.target] if isinstance(node, ast.AnnAssign) else [])
        if node_value := getattr(node, "value", None):
            if any(isinstance(t, ast.Name) and t.id == "PROVIDER_ENDPOINTS" for t in targets):
                urls.extend(ast.literal_eval(node_value).values())
    from core.json import load_json_with_comments
    registry = load_json_with_comments(repo / "core/llm/model_brokers/registry.json")
    urls.extend(row["upstream_base_url"] for row in registry["brokers"])
    names = {urlsplit(url).hostname for url in urls}
    return _ALWAYS | {name for name in names if name and name not in ("localhost", "127.0.0.1")}


def is_provider(host: object, hosts: frozenset[str]) -> bool:
    if isinstance(host, (bytes, bytearray)):
        host = bytes(host).decode("ascii", "replace")
    if not isinstance(host, str):
        return False
    name = host.lower().rstrip(".")
    return name in hosts or _REGIONAL.fullmatch(name) is not None


def _watch(event: str, args: tuple) -> None:
    if event in _LOOKUPS:
        host = args[0]
    elif event == "socket.connect" and isinstance(args[1], tuple) and args[1]:
        host = args[1][0]
    else:
        return
    if is_provider(host, _hosts):
        _attempts.append(str(host))
        raise ProviderAccessBlocked(f"tests may not contact the model provider {host}")


def _take_attempts() -> list[str]:
    taken = sorted(set(_attempts))
    _attempts.clear()
    return taken


def pytest_configure() -> None:
    global _hosts, _installed
    if _installed or os.environ.get("RAPTOR_TEST_LIVE_LLM") == "1":
        return
    _hosts = provider_hosts()
    sys.addaudithook(_watch)
    _installed = True


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(
        item: pytest.Item) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    report = yield
    tried = _take_attempts()
    if tried:
        note = (f"{item.nodeid} tried to contact a model provider: {', '.join(tried)}. "
                "Nothing was sent. Use a stub or a local server.")
        if report.outcome == "failed":
            report.sections.append(("Model provider contact", note))
        else:
            report.outcome = "failed"
            report.longrepr = note
    return report


@pytest.hookimpl(trylast=True)
def pytest_sessionfinish(session: pytest.Session) -> None:
    tried = _take_attempts()
    if tried:
        print(f"\nA model provider was contacted outside any test: {', '.join(tried)}",
              file=sys.stderr)
        if session.exitstatus == 0:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
