"""The availability probe and browser engine select the same explicit runtime."""
import sys
from types import ModuleType
from unittest.mock import MagicMock

import pytest

from packages.web.browser import BrowserEngine, browser_available


@pytest.fixture
def driver(monkeypatch):
    package = ModuleType("playwright")
    package.__path__ = []
    api = ModuleType("playwright.sync_api")
    controller = MagicMock()
    runtime = MagicMock()
    runtime.chromium.launch.return_value.new_browser_cdp_session.return_value.send.return_value = {"arguments": []}
    controller.__enter__.return_value = runtime
    controller.start.return_value = runtime
    api.sync_playwright = MagicMock(return_value=controller)
    monkeypatch.setitem(sys.modules, "playwright", package)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", api)
    from contextlib import contextmanager
    from packages.web import _browser_sandbox
    @contextmanager
    def confined(*args, **kwargs):
        yield lambda factory: factory().start()
    monkeypatch.setattr(_browser_sandbox, 'confined_driver', confined)
    monkeypatch.setattr(_browser_sandbox, 'require_inner_sandbox_compatibility', lambda enabled: None)
    monkeypatch.setattr(BrowserEngine, "_proxy_settings", lambda self: None)
    monkeypatch.delenv("RAPTOR_WEB_BROWSER_EXECUTABLE", raising=False)
    return runtime, controller


@pytest.mark.parametrize("path", [None, "/usr/bin/chromium", "/opt/browser install/chromium"])
def test_probe_and_engine_share_browser_selection(driver, monkeypatch, path):
    runtime, _ = driver
    if path is not None:
        monkeypatch.setenv("RAPTOR_WEB_BROWSER_EXECUTABLE", path)
    assert browser_available()
    with BrowserEngine("https://target.invalid", addresses=()):
        pass
    assert runtime.chromium.launch.call_count == 2
    for call in runtime.chromium.launch.call_args_list:
        expected = {"headless": True, "chromium_sandbox": True, "args": ["--enable-automation", "--host-resolver-rules=MAP * ~NOTFOUND"]}
        if path is not None:
            expected["executable_path"] = path
        assert call.kwargs == expected
    context_args = runtime.chromium.launch.return_value.new_context.call_args.kwargs
    assert context_args["service_workers"] == "block"


def test_failed_explicit_browser_never_falls_back(driver, monkeypatch):
    runtime, _ = driver
    monkeypatch.setenv("RAPTOR_WEB_BROWSER_EXECUTABLE", "/missing/chromium")
    runtime.chromium.launch.side_effect = RuntimeError("missing browser")
    assert not browser_available()
    runtime.chromium.launch.assert_called_once_with(headless=True, chromium_sandbox=True, args=["--enable-automation", "--host-resolver-rules=MAP * ~NOTFOUND"], executable_path="/missing/chromium")


def test_relative_override_fails_before_starting_driver(driver, monkeypatch):
    runtime, controller = driver
    monkeypatch.setenv("RAPTOR_WEB_BROWSER_EXECUTABLE", "./chromium")
    with pytest.raises(ValueError, match="absolute path"):
        with BrowserEngine("https://target.invalid"):
            pass
    controller.start.assert_not_called()
    runtime.chromium.launch.assert_not_called()


def test_explicit_inner_waiver_does_not_retry_automatically(driver):
    runtime, _ = driver
    with BrowserEngine("https://target.invalid", allow_unsandboxed_chromium=True):
        pass
    assert runtime.chromium.launch.call_args.kwargs['chromium_sandbox'] is False


def test_context_setup_failure_unwinds_driver(driver):
    runtime, _ = driver
    runtime.chromium.launch.return_value.new_context.side_effect = RuntimeError('owned context error')
    assert not browser_available()
    runtime.stop.assert_called_once()
    runtime.chromium.launch.return_value.close.assert_called_once()


@pytest.mark.parametrize('flag', ['--no-sandbox', '--no-sandbox=true', '--disable-namespace-sandbox'])
def test_runtime_cannot_silently_disable_required_inner_sandbox(driver, flag):
    runtime, _ = driver
    runtime.chromium.launch.return_value.new_browser_cdp_session.return_value.send.return_value = {'arguments':[flag]}
    assert not browser_available()
    assert runtime.chromium.launch.call_count == 1
    runtime.stop.assert_called_once()


def test_probe_refusal_redacts_and_escapes_diagnostics(driver, caplog):
    runtime, _ = driver
    runtime.chromium.launch.side_effect = RuntimeError('https://user:owned-password@proxy.invalid/ \x1b[31m ' + 'x'*7000 + ' owned diagnostic tail')
    assert not browser_available()
    assert 'owned-password' not in caplog.text
    assert '\x1b' not in caplog.text
    assert 'owned diagnostic tail' in caplog.text


def test_incompatible_inner_policy_refuses_before_starting_transport(driver, monkeypatch):
    from packages.web import _browser_sandbox
    runtime, controller = driver
    def refused(enabled):
        assert enabled is True
        raise RuntimeError('owned nested Seatbelt refusal')
    monkeypatch.setattr(_browser_sandbox, 'require_inner_sandbox_compatibility', refused)
    with pytest.raises(RuntimeError, match='nested Seatbelt'):
        with BrowserEngine('https://target.invalid'):
            pytest.fail('incompatible browser started')
    controller.start.assert_not_called()
    runtime.chromium.launch.assert_not_called()


@pytest.mark.parametrize("url, addresses, rule", [
    ("https://target.example", ("203.0.113.9", "2001:db8::9"), "MAP target.example 203.0.113.9"),
    ("https://target.example:8443", ("2001:db8::9",), "MAP target.example [2001:db8::9]"),
    ("https://b\u00fccher.example", ("203.0.113.9",), "MAP xn--bcher-kva.example 203.0.113.9"),
    ("https://203.0.113.9", (), "EXCLUDE 203.0.113.9"), ("https://[2001:db8::9]", (), "EXCLUDE 2001:db8::9")])
def test_the_browser_knows_only_the_target(driver, url, addresses, rule):
    runtime, _ = driver
    with BrowserEngine(url, addresses=addresses):
        pass
    assert runtime.chromium.launch.call_args.kwargs["args"][-1] == f"--host-resolver-rules={rule}, MAP * ~NOTFOUND"


@pytest.mark.parametrize("host", ["target.example,map * 203.0.113.9", "[v1.:,map * 203.0.113.9]", "[fe80::1%,map * 203.0.113.9]"])
def test_a_host_name_cannot_add_a_rule(driver, host):
    runtime, _ = driver
    with pytest.raises(ValueError, match="cannot use the host name"):
        with BrowserEngine(f"https://{host}", addresses=("203.0.113.9",)):
            pass
    runtime.chromium.launch.assert_not_called()
