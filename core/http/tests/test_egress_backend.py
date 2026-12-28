"""Tests for core.http.egress_backend.EgressClient (urllib3-backed).

The macOS integration case uses a captive TLS server to exercise the
Seatbelt child-to-parent proxy route without external network access.
"""

from __future__ import annotations

from contextlib import ExitStack, closing

import os
import shutil
import ssl
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from packages.web.tests.http_server import start_http_server

import urllib3

# core/http/tests/test_egress_backend.py -> repo root

from core.testing.module_bindings import patch_module_attribute


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from core.http import HttpError, default_client
from core.http.egress_backend import EgressClient
from core.http.urllib_backend import UrllibClient
from core.testing.spawn_kwargs import spawn_kwargs


# ---------------------------------------------------------------------------
# Wiring — host registration + ProxyManager construction
# ---------------------------------------------------------------------------

class TestEgressClientWiring:
    """Verifies EgressClient registers hosts with the proxy and constructs
    a urllib3.ProxyManager pointing at the in-process proxy."""

    def _stub_proxy(self, port: int = 12345):
        proxy = MagicMock()
        proxy.port = port
        return proxy

    @patch("core.sandbox.proxy.get_proxy")
    def test_registers_hosts_with_proxy(self, mock_get_proxy):
        mock_get_proxy.return_value = self._stub_proxy()
        EgressClient(["api.osv.dev", "services.nvd.nist.gov"])
        called_hosts = set(mock_get_proxy.call_args.args[0])
        assert {"api.osv.dev", "services.nvd.nist.gov"} <= called_hosts

    @patch("core.sandbox.proxy.get_proxy")
    def test_uses_proxy_manager(self, mock_get_proxy):
        """The injected pool must be a urllib3.ProxyManager (not a plain
        PoolManager) — that's what enforces routing through the proxy
        for every request, with no no_proxy bypass."""
        mock_get_proxy.return_value = self._stub_proxy(port=54321)
        client = EgressClient(["api.osv.dev"])
        assert isinstance(client._http, urllib3.ProxyManager)

    @patch("core.sandbox.proxy.get_proxy")
    def test_inherits_urllib_retry_logic(self, mock_get_proxy):
        """EgressClient extends UrllibClient — retry/parse/size-cap all
        inherited. Smoke-test: isinstance + public API present."""
        mock_get_proxy.return_value = self._stub_proxy()
        client = EgressClient(["api.osv.dev"])
        assert isinstance(client, UrllibClient)
        assert callable(client.get_json)
        assert callable(client.post_json)
        assert callable(client.get_bytes)

    @patch("core.sandbox.proxy.get_proxy")
    def test_iterable_hosts_accepted(self, mock_get_proxy):
        """allowed_hosts can be any iterable, not just a list."""
        mock_get_proxy.return_value = self._stub_proxy()
        EgressClient(("a.com", "b.com"))
        EgressClient(h for h in ["c.com"])

    @patch("core.sandbox.proxy.get_proxy")
    def test_get_request_routes_through_proxy(self, mock_get_proxy):
        """A GET request must go through the injected ProxyManager —
        urllib3.ProxyManager forwards every CONNECT to the proxy URL,
        no no_proxy bypass."""
        mock_get_proxy.return_value = self._stub_proxy()
        client = EgressClient(["example.com"])
        # Replace the pool with a stub.
        fake_resp = MagicMock()
        fake_resp.status = 200
        fake_resp.headers = {}
        fake_resp.stream = lambda cs, decode_content=True: iter(
            [b'{"ok": true}'],
        )
        fake_resp.release_conn = MagicMock()
        client._http = MagicMock()
        client._http.request.return_value = fake_resp

        result = client.get_json("https://example.com/api")
        assert result == {"ok": True}
        client._http.request.assert_called_once()


class TestProxyManagerHasNoBypass:
    """The whole reason for the urllib3 swap (besides pooling) was that
    stdlib urllib's ProxyHandler silently honoured no_proxy env vars,
    bypassing our chokepoint. urllib3's ProxyManager doesn't read
    no_proxy at request time — every request is forwarded.

    These tests verify the property by inspecting the constructed pool.
    """

    @patch("core.sandbox.proxy.get_proxy")
    def test_no_proxy_env_does_not_affect_pool_construction(
        self, mock_get_proxy, monkeypatch,
    ):
        mock_get_proxy.return_value = MagicMock(port=12345)
        # Set no_proxy to its most aggressive form before constructing.
        monkeypatch.setenv("no_proxy", "*")
        monkeypatch.setenv("NO_PROXY", "*")

        client = EgressClient(["api.osv.dev"])

        # Smoke check: ProxyManager constructed; client._http is the
        # ProxyManager. The fact that urllib3.ProxyManager doesn't
        # call proxy_bypass() at request time is intrinsic to urllib3 —
        # we don't need to test urllib3 itself, only that we use it.
        assert isinstance(client._http, urllib3.ProxyManager)


# ---------------------------------------------------------------------------
# URL scheme validation
# ---------------------------------------------------------------------------

class TestSupportedSchemes:

    @patch("core.sandbox.proxy.get_proxy")
    def test_unsupported_scheme_rejected(self, mock_get_proxy):
        mock_get_proxy.return_value = MagicMock(port=12345)
        with closing(EgressClient(["example.com"])) as client:
            with pytest.raises(HttpError, match="scheme 'ftp'"):
                client.get_json("ftp://example.com/api")


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

class TestDefaultClientWithHosts:

    @patch("core.sandbox.proxy.get_proxy")
    def test_with_hosts_returns_egress(self, mock_get_proxy):
        mock_get_proxy.return_value = MagicMock(port=1234)
        c = default_client(allowed_hosts=["api.osv.dev"])
        assert isinstance(c, EgressClient)


# ---------------------------------------------------------------------------
# Seatbelt child behind the parent's egress proxy
# ---------------------------------------------------------------------------

class TestNetnsParentProxy:
    """A launcher's own child in a loopback-only namespace uses its proxy."""

    @pytest.fixture
    def child(self, monkeypatch):
        from core.http import egress_backend
        patch_module_attribute(monkeypatch, egress_backend, 'sys', "platform", "linux")
        monkeypatch.setattr(egress_backend, "_behind_parent_proxy", False)
        monkeypatch.setattr(egress_backend, "_only_loopback_network", lambda: True)
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:43210")
        egress_backend.use_parent_proxy()
        return monkeypatch

    @patch("core.sandbox.proxy.get_proxy")
    def test_uses_the_launchers_proxy(self, mock_get_proxy, child):
        assert EgressClient(["api.osv.dev"])._http.proxy.port == 43210
        mock_get_proxy.assert_not_called()

    @pytest.mark.parametrize("mutate", ["not_told", "wider_network", "elsewhere", "bad_port"])
    @patch("core.sandbox.proxy.get_proxy")
    def test_any_failed_condition_keeps_in_process_proxy(self, mock_get_proxy, child, mutate):
        from core.http import egress_backend
        if mutate == "not_told":
            child.setattr(egress_backend, "_behind_parent_proxy", False)
        elif mutate == "wider_network":
            child.setattr(egress_backend, "_only_loopback_network", lambda: False)
        elif mutate == "elsewhere":
            child.setenv("HTTPS_PROXY", "http://proxy.example.invalid:43210")
        else:
            child.setenv("HTTPS_PROXY", "http://127.0.0.1:99999")
        mock_get_proxy.return_value = MagicMock(port=1234)
        assert EgressClient(["api.osv.dev"])._http.proxy.port == 1234

    @pytest.mark.skipif(sys.platform != "linux", reason="Linux interface listing")
    def test_interface_listing_reads_the_kernel(self):
        from core.http import egress_backend
        addressed = subprocess.run(["ip", "-4", "-o", "addr"], capture_output=True,
                                   text=True).stdout.split("\n") if shutil.which("ip") else None
        if addressed is None:
            pytest.skip("ip not installed")
        names = {line.split()[1] for line in addressed if line}
        assert {name.decode() for name in egress_backend._ipv4_interfaces()} == names

    @pytest.mark.parametrize(("names", "ipv6", "alone"), [
        ({b"lo"}, False, True), ({b"lo"}, True, False), ({b"lo", b"eth0"}, False, False),
        (set(), False, False)])
    def test_only_loopback_means_no_other_way_out(self, monkeypatch, names, ipv6, alone):
        from core.http import egress_backend
        monkeypatch.setattr(egress_backend, "_ipv4_interfaces", lambda: names)
        monkeypatch.setattr(egress_backend, "_reaches_ipv6", lambda: ipv6)
        assert egress_backend._only_loopback_network() is alone


class TestSeatbeltParentProxy:
    """A macOS seatbelt child under (deny network*) cannot bind an
    in-process proxy; EgressClient routes through the parent proxy the
    spawn layer named — only on darwin, only with the marker matching
    HTTPS_PROXY on a loopback URL, only when the kernel reports the
    process as sandboxed."""

    URL = "http://127.0.0.1:43210"

    @pytest.fixture
    def child_env(self, monkeypatch):
        from core.http import egress_backend
        from core.sandbox.seatbelt import PARENT_EGRESS_PROXY_ENV
        patch_module_attribute(monkeypatch, egress_backend, 'sys', "platform", "darwin")
        monkeypatch.setattr(egress_backend, "_process_is_sandboxed",
                            lambda: True)
        monkeypatch.setenv(PARENT_EGRESS_PROXY_ENV, self.URL)
        monkeypatch.setenv("HTTPS_PROXY", self.URL)
        return monkeypatch

    @patch("core.sandbox.proxy.get_proxy")
    def test_routes_via_parent_without_starting_a_proxy(
            self, mock_get_proxy, child_env):
        client = EgressClient(["api.osv.dev"])
        mock_get_proxy.assert_not_called()
        assert isinstance(client._http, urllib3.ProxyManager)
        assert client._http.proxy.port == 43210
        assert client._http.proxy.host == "127.0.0.1"

    @pytest.mark.parametrize("mutate", [
        "not_darwin", "not_sandboxed", "no_marker",
        "marker_mismatch", "non_loopback",
    ])
    @patch("core.sandbox.proxy.get_proxy")
    def test_any_failed_condition_keeps_in_process_proxy(
            self, mock_get_proxy, child_env, mutate):
        from core.http import egress_backend
        from core.sandbox.seatbelt import PARENT_EGRESS_PROXY_ENV
        if mutate == "not_darwin":
            patch_module_attribute(child_env, egress_backend, 'sys', "platform", "linux")
        elif mutate == "not_sandboxed":
            child_env.setattr(egress_backend, "_process_is_sandboxed",
                              lambda: False)
        elif mutate == "no_marker":
            child_env.delenv(PARENT_EGRESS_PROXY_ENV)
        elif mutate == "marker_mismatch":
            child_env.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
        elif mutate == "non_loopback":
            child_env.setenv(PARENT_EGRESS_PROXY_ENV, "http://evil:43210")
            child_env.setenv("HTTPS_PROXY", "http://evil:43210")
        mock_get_proxy.return_value = MagicMock(port=1234)
        client = EgressClient(["api.osv.dev"])
        mock_get_proxy.assert_called_once()
        assert client._http.proxy.port == 1234

    @pytest.mark.darwin_native
    def test_real_seatbelt_child_uses_parent_proxy_allowlist(
            self, tmp_path, monkeypatch):
        """A real seatbelt child reaches an allowed TLS server through
        the parent lane, while the same lane rejects an undeclared host."""
        from core.sandbox import _macos_spawn, proxy as proxy_mod

        cert = tmp_path / "server-cert.pem"
        key = tmp_path / "server-key.pem"
        subprocess.run(
            [
                "/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-nodes", "-keyout", str(key), "-out", str(cert),
                "-days", "1", "-subj", "/CN=127.0.0.1",
                "-addext", "subjectAltName=IP:127.0.0.1",
                "-addext", "basicConstraints=critical,CA:TRUE",
            ],
            check=True, capture_output=True,
        )

        hits: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                body = b'{"via": "parent-proxy"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        try:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            tls.load_cert_chain(certfile=cert, keyfile=key)
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        except BaseException:
            server.server_close()
            raise
        with ExitStack() as cleanup:
            start_http_server(server, cleanup.callback)
            cleanup.callback(proxy_mod._reset_for_tests)
            for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
                         "http_proxy", "https_proxy", "all_proxy", "no_proxy"):
                monkeypatch.delenv(name, raising=False)
            proxy_mod._reset_for_tests()
            # The captive server is loopback; the real _ip_is_blocked
            # gate rejects non-global IPs (tested independently in
            # test_proxy_ip_blocklist.py — loopback, RFC 1918, CGNAT,
            # NAT64, metadata endpoint). Patch here so the integration
            # wiring test can reach its own server.
            monkeypatch.setattr(
                proxy_mod, "_ip_is_blocked", lambda _ip: False,
            )
            server_port = server.server_address[1]
            parent_proxy = proxy_mod.get_proxy(["127.0.0.1"])
            proxy_port = parent_proxy.bind_tcp_lane(
                label="seatbelt-egress-integration",
                allowed_hosts=["127.0.0.1"],
                allowed_ports=[server_port],
            )
            proxy_url = f"http://127.0.0.1:{proxy_port}"
            repo = Path(__file__).resolve().parents[3]
            child_script = (
                "import sys\n"
                f"sys.path.insert(0, {str(repo)!r})\n"
                "from core.http import HttpError\n"
                "from core.http.egress_backend import EgressClient\n"
                "client = EgressClient(['127.0.0.1'])\n"
                f"client._http.connection_pool_kw['ca_certs'] = {str(cert)!r}\n"
                f"allowed = client.get_json("
                f"'https://127.0.0.1:{server_port}/ok',"
                " timeout=5, total_timeout=8, retries=0)\n"
                "print('allowed-ok' if allowed == {'via': 'parent-proxy'}"
                " else 'allowed-wrong')\n"
                "try:\n"
                f"    client.get_json("
                f"'https://localhost:{server_port}/denied',"
                " timeout=5, total_timeout=8, retries=0)\n"
                "except HttpError as exc:\n"
                "    print('disallowed-denied' if"
                " 'host not on the allowlist' in str(exc) else"
                " 'disallowed-wrong-error')\n"
                "else:\n"
                "    print('disallowed-reached')\n"
            )
            result = _macos_spawn.run_sandboxed(
                [sys.executable, "-I", "-c", child_script], **spawn_kwargs(
                output=str(tmp_path), block_network=True,
                seccomp_profile="full", use_egress_proxy=True,
                proxy_port=proxy_port, keep_trust_markers=True,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                     "HTTPS_PROXY": proxy_url},
                capture_output=True, text=True, timeout=30,))
            assert result.returncode == 0, (result.stdout, result.stderr)
            assert result.stdout.splitlines() == [
                "allowed-ok", "disallowed-denied",
            ], (result.stdout, result.stderr)
            assert hits == ["/ok"]

    @pytest.mark.parametrize("bad_url", [
        "http://127.0.0.1:0",
        "http://127.0.0.1:65536",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:100000",
        "http://[::1]:43210",
        "http://localhost:43210",
        "https://127.0.0.1:43210",
    ])
    def test_invalid_proxy_urls_rejected(self, bad_url, child_env):
        """URLs outside the strict loopback + valid-port window must
        never be trusted as a parent proxy marker."""
        from core.sandbox.seatbelt import PARENT_EGRESS_PROXY_ENV
        child_env.setenv(PARENT_EGRESS_PROXY_ENV, bad_url)
        child_env.setenv("HTTPS_PROXY", bad_url)
        from core.http.egress_backend import _seatbelt_parent_proxy_url
        assert _seatbelt_parent_proxy_url() is None


class TestIpBlocklistCoverageExists:
    """The seatbelt integration test patches _ip_is_blocked.  This
    pins the contract that the IP gate is independently tested, so
    the accommodation doesn't silently become a coverage gap if
    that test file is deleted or renamed."""

    def test_ip_blocklist_test_module_exists(self):
        from pathlib import Path
        blocklist_tests = (
            Path(__file__).resolve().parents[2]
            / "sandbox" / "tests" / "test_proxy_ip_blocklist.py"
        )
        assert blocklist_tests.exists(), (
            "test_proxy_ip_blocklist.py is missing — the seatbelt "
            "integration test patches _ip_is_blocked and relies on "
            "that file for independent IP-gate coverage"
        )
