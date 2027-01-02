"""Tests for ``core.llm.egress`` — LLM SDK egress via in-process proxy.

Two layers:
  * ``derive_allowlist`` — pure function over LLMConfig shape. Easy to
    test in isolation.
  * ``enable_llm_egress`` — mutates env + spawns proxy singleton.
    Tested with a stub proxy (avoids actually opening a port) plus
    explicit env reset between tests so the global state doesn't
    leak across the suite.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

if __name__ == "__main__":
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
    except IndexError:                                      # pragma: no cover
        pass

from core.llm import egress
from core.llm.config import LLMConfig, ModelConfig

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


# Note: env-var cleanup + ``egress._enabled`` reset for every test in
# this directory is handled by ``core/llm/tests/conftest.py``'s autouse
# fixture. See that file for the test-pollution rationale.


@pytest.fixture
def stub_proxy(monkeypatch):
    """Replace ``core.sandbox.proxy.get_proxy`` with a stub that
    records the allowlist passed in and returns an object with a
    fixed ``.port``. Avoids spinning up a real TCP listener for tests
    that don't need it."""
    seen_calls = []

    class _StubProxy:
        port = 51234

    def stub_get_proxy(allowed_hosts, **kwargs):
        seen_calls.append(list(allowed_hosts))
        return _StubProxy()

    import core.sandbox.proxy as proxy_mod
    monkeypatch.setattr(proxy_mod, "get_proxy", stub_get_proxy)
    yield seen_calls


def _model(provider: str = "anthropic", model_name: str = "x",
           api_base: str | None = None) -> ModelConfig:
    return ModelConfig(
        provider=provider,
        model_name=model_name,
        max_context=200000,
        api_key="k",
        api_base=api_base,
    )


def _config(primary=None, fallbacks=None, specialized=None) -> LLMConfig:
    """Bypass autodetect — we craft the config explicitly."""
    cfg = LLMConfig.__new__(LLMConfig)
    cfg.primary_model = primary
    cfg.fallback_models = fallbacks or []
    cfg.specialized_models = specialized or {}
    return cfg


# ---------------------------------------------------------------------------
# derive_allowlist — pure function tests
# ---------------------------------------------------------------------------


class TestDeriveAllowlist:
    def test_empty_config_returns_empty(self):
        cfg = _config()
        assert egress.derive_allowlist(cfg) == set()

    def test_anthropic_default_uses_known_default(self):
        cfg = _config(primary=_model(provider="anthropic"))
        assert egress.derive_allowlist(cfg) == {"api.anthropic.com"}

    def test_openai_default_uses_provider_endpoints(self):
        cfg = _config(primary=_model(provider="openai"))
        # Use set equality / superset checks rather than ``in``
        # against the returned set — CodeQL's
        # py/incomplete-url-substring-sanitization rule false-positives
        # on string-shaped LHS in ``in`` checks even when RHS is
        # explicitly a set. ``issuperset`` makes the set semantics
        # unambiguous.
        assert egress.derive_allowlist(cfg).issuperset({"api.openai.com"})

    def test_operator_api_base_overrides_default(self):
        """Operator routes Anthropic via internal gateway: the
        operator's hostname lands in the allowlist; the
        ``api.anthropic.com`` default does NOT (because the operator
        explicitly didn't go there)."""
        cfg = _config(primary=_model(
            provider="anthropic",
            api_base="https://gateway.internal.corp/anthropic/v1",
        ))
        hosts = egress.derive_allowlist(cfg)
        assert hosts.issuperset({"gateway.internal.corp"})
        assert hosts.isdisjoint({"api.anthropic.com"})

    def test_multi_provider_panel(self):
        """A multi-model dispatch with primary + fallback + specialized
        across providers contributes every distinct hostname."""
        cfg = _config(
            primary=_model(provider="anthropic"),
            fallbacks=[_model(provider="openai", model_name="gpt-x")],
            specialized={
                "verdict_binary": _model(
                    provider="mistral", model_name="mistral-fast",
                ),
            },
        )
        hosts = egress.derive_allowlist(cfg)
        assert hosts.issuperset(
            {"api.anthropic.com", "api.openai.com", "api.mistral.ai"}
        )

    def test_ollama_only_localhost(self):
        cfg = _config(primary=_model(
            provider="ollama",
            model_name="llama3",
            api_base="http://localhost:11434/v1",
        ))
        # localhost SHOULD show up here — derive_allowlist is pure
        # discovery; the loopback bypass happens in enable_llm_egress.
        hosts = egress.derive_allowlist(cfg)
        assert hosts.issuperset({"localhost"})

    def test_unknown_provider_no_endpoint(self):
        """A provider with no ``api_base`` and no entry in
        PROVIDER_ENDPOINTS / KNOWN_DEFAULTS contributes nothing —
        rather than crashing the egress wiring."""
        cfg = _config(primary=_model(
            provider="totally-made-up", model_name="x",
        ))
        assert egress.derive_allowlist(cfg) == set()

    def test_malformed_api_base_skipped(self):
        cfg = _config(primary=_model(
            provider="anthropic",
            api_base="not a url",
        ))
        # Should not crash; falls back to the configured provider's
        # default if api_base parses to no host.
        hosts = egress.derive_allowlist(cfg)
        # urlparse on "not a url" yields no hostname; we silently skip
        # this entry rather than substituting the default.
        assert hosts.isdisjoint({"api.anthropic.com"})

    def test_api_base_with_port_extracts_host_only(self):
        cfg = _config(primary=_model(
            provider="openai",
            api_base="https://gateway.corp:8443/v1",
        ))
        # Hostname only, no port
        assert egress.derive_allowlist(cfg) == {"gateway.corp"}


# ---------------------------------------------------------------------------
# enable_llm_egress — env mutation + idempotency tests
# ---------------------------------------------------------------------------


class TestEnableLLMEgress:
    def test_sets_https_proxy_env_var(self, stub_proxy):
        cfg = _config(primary=_model(provider="anthropic"))
        egress.enable_llm_egress(cfg)
        assert os.environ["HTTPS_PROXY"] == "http://127.0.0.1:51234"
        assert os.environ["https_proxy"] == "http://127.0.0.1:51234"

    def test_sets_http_proxy_to_chokepoint_too(self, stub_proxy):
        """Plain ``http://`` endpoints consult HTTP_PROXY, not
        HTTPS_PROXY. Pre-fix only HTTPS_PROXY was pointed at the
        chokepoint, so exactly those calls connected DIRECT and
        bypassed the hostname allowlist entirely. Both spellings must
        carry the chokepoint pointer."""
        cfg = _config(primary=_model(provider="anthropic"))
        egress.enable_llm_egress(cfg)
        assert os.environ["HTTP_PROXY"] == "http://127.0.0.1:51234"
        assert os.environ["http_proxy"] == "http://127.0.0.1:51234"

    def test_appends_loopback_to_no_proxy(self, stub_proxy):
        cfg = _config(primary=_model(provider="anthropic"))
        egress.enable_llm_egress(cfg)
        # Parse NO_PROXY as a set so the assertion is set-membership
        # rather than substring containment (CodeQL's URL-substring
        # rule false-positives on the latter).
        entries = {p.strip() for p in os.environ["NO_PROXY"].split(",")}
        assert entries.issuperset({"localhost", "127.0.0.1"})

    def test_preserves_operator_no_proxy_entries(self, stub_proxy, monkeypatch):
        monkeypatch.setenv("NO_PROXY", "internal.corp,*.test")
        cfg = _config(primary=_model(provider="anthropic"))
        egress.enable_llm_egress(cfg)
        np = os.environ["NO_PROXY"]
        entries = [p.strip() for p in np.split(",")]
        assert set(entries).issuperset(
            {"internal.corp", "*.test", "localhost"}
        )
        # Order: operator entries first
        assert entries.index("internal.corp") < entries.index("localhost")

    def test_no_double_localhost_when_already_present(self, stub_proxy, monkeypatch):
        monkeypatch.setenv("NO_PROXY", "localhost,internal.corp")
        cfg = _config(primary=_model(provider="anthropic"))
        egress.enable_llm_egress(cfg)
        entries = [p.strip() for p in os.environ["NO_PROXY"].split(",")]
        # Each entry exactly once
        assert entries.count("localhost") == 1

    def test_empty_allowlist_no_op(self, stub_proxy, monkeypatch):
        """No models configured (autodetect-empty) → no env mutation,
        no proxy bring-up. Operator who runs in CC-only or no-LLM
        modes shouldn't see HTTPS_PROXY appear in their environment."""
        cfg = _config()  # nothing configured
        egress.enable_llm_egress(cfg)
        assert "HTTPS_PROXY" not in os.environ
        assert stub_proxy == []  # get_proxy not invoked

    def test_ollama_only_no_op(self, stub_proxy):
        """Ollama-only setups have a single localhost host — no remote
        endpoints, so the chokepoint is meaningless. Skip the env
        mutation entirely so the SDK talks direct to localhost."""
        cfg = _config(primary=_model(
            provider="ollama",
            model_name="llama3",
            api_base="http://localhost:11434/v1",
        ))
        egress.enable_llm_egress(cfg)
        assert "HTTPS_PROXY" not in os.environ
        assert stub_proxy == []

    def test_idempotent_env_not_re_overwritten(self, stub_proxy):
        """Two LLMClient constructions in the same process must not
        re-overwrite HTTPS_PROXY (which by now points at our proxy).
        Subsequent calls only union the allowlist."""
        cfg = _config(primary=_model(provider="anthropic"))
        egress.enable_llm_egress(cfg)

        # Mutate the env to detect a second overwrite if it happens.
        os.environ["HTTPS_PROXY"] = "http://sentinel:99"
        egress.enable_llm_egress(cfg)
        assert os.environ["HTTPS_PROXY"] == "http://sentinel:99", (
            "second call should not overwrite HTTPS_PROXY"
        )

    def test_idempotent_unions_allowlist(self, stub_proxy):
        """Second call with a wider config adds new hosts to the
        existing in-process proxy via ``get_proxy``'s union semantics."""
        cfg1 = _config(primary=_model(provider="anthropic"))
        cfg2 = _config(primary=_model(provider="openai"))
        egress.enable_llm_egress(cfg1)
        egress.enable_llm_egress(cfg2)
        assert len(stub_proxy) == 2
        assert set(stub_proxy[0]).issuperset({"api.anthropic.com"})
        assert set(stub_proxy[1]).issuperset({"api.openai.com"})

    def test_proxy_brought_up_before_env_overwrite(self, monkeypatch):
        """Critical ordering: ``get_proxy`` must be called BEFORE we
        overwrite HTTPS_PROXY, so the proxy reads the operator's
        upstream chain (corporate proxy autodetect) rather than its
        own self-pointer.

        Asserted by recording the value HTTPS_PROXY had at the moment
        ``get_proxy`` was invoked."""
        monkeypatch.setenv("HTTPS_PROXY", "http://corp:8080")

        captured = {}

        class _StubProxy:
            port = 51234

        def stub_get_proxy(allowed_hosts, **kwargs):
            captured["env_at_call"] = os.environ.get("HTTPS_PROXY")
            return _StubProxy()

        import core.sandbox.proxy as proxy_mod
        monkeypatch.setattr(proxy_mod, "get_proxy", stub_get_proxy)

        cfg = _config(primary=_model(provider="anthropic"))
        egress.enable_llm_egress(cfg)

        assert captured["env_at_call"] == "http://corp:8080", (
            "get_proxy must see the operator's HTTPS_PROXY for "
            "upstream chain autodetect; saw "
            f"{captured.get('env_at_call')!r} instead"
        )
        # And after the call, env is overwritten.
        assert os.environ["HTTPS_PROXY"] == "http://127.0.0.1:51234"

    def test_loopback_excluded_from_proxy_allowlist(self, stub_proxy):
        """A multi-provider config that includes both remote hosts
        AND localhost (e.g. Ollama fallback) must NOT register
        localhost on the chokepoint allowlist — that would let an
        attacker register a localhost service and reach it via the
        chokepoint, defeating the isolation."""
        cfg = _config(
            primary=_model(provider="anthropic"),
            fallbacks=[_model(
                provider="ollama",
                model_name="llama",
                api_base="http://localhost:11434/v1",
            )],
        )
        egress.enable_llm_egress(cfg)
        assert stub_proxy, "get_proxy should have been called"
        registered = set(stub_proxy[0])
        assert registered.issuperset({"api.anthropic.com"})
        assert registered.isdisjoint({"localhost", "127.0.0.1"})


# ---------------------------------------------------------------------------
# Subprocess-strip layer separation
# ---------------------------------------------------------------------------


class TestSubprocessStripStillWorks:
    """The subprocess-env strip in get_safe_env() must continue to
    remove HTTPS_PROXY even when we set it in the parent process —
    they're at different layers and must not interfere."""

    def test_get_safe_env_strips_https_proxy(self, stub_proxy):
        from core.config import RaptorConfig

        cfg = _config(primary=_model(provider="anthropic"))
        egress.enable_llm_egress(cfg)
        assert "HTTPS_PROXY" in os.environ  # Sanity: parent has it

        env = RaptorConfig.get_safe_env()
        assert "HTTPS_PROXY" not in env
        assert "https_proxy" not in env


# ---------------------------------------------------------------------------
# Loopback helpers + Ollama-only NO_PROXY hygiene
# ---------------------------------------------------------------------------


class TestUrlIsLoopback:
    def test_loopback_forms(self):
        assert egress.url_is_loopback("http://localhost:11434/v1")
        assert egress.url_is_loopback("http://127.0.0.1:11434")
        assert egress.url_is_loopback("http://127.1.2.3:8080/x")
        assert egress.url_is_loopback("http://0.0.0.0:11434")
        assert egress.url_is_loopback("http://[::1]:11434")

    def test_remote_forms(self):
        assert not egress.url_is_loopback("https://api.anthropic.com")
        assert not egress.url_is_loopback("http://ollama.internal.corp:11434")
        assert not egress.url_is_loopback("not a url")

    def test_loopback_lookalike_hostnames_are_not_loopback(self):
        """Only IP literals earn the loopback classification — a
        '127.'-prefixed HOSTNAME resolves wherever its owner points it,
        and classifying it loopback fetched it DIRECT past the proxy
        and the chokepoint allowlist."""
        assert not egress._is_loopback("127.attacker.example")
        assert not egress._is_loopback("127.0.0.1.evil")
        assert not egress._is_loopback("localhost.attacker.example")
        assert not egress.url_is_loopback("http://127.attacker.example/x")

    def test_ip_literals_still_loopback(self):
        """Other direction: real loopback literals keep the bypass."""
        assert egress._is_loopback("127.0.0.1")
        assert egress._is_loopback("127.5.4.3")  # full 127.0.0.0/8
        assert egress._is_loopback("::1")
        assert egress._is_loopback("[::1]")
        assert egress._is_loopback("localhost")
        assert egress._is_loopback("0.0.0.0")


class TestIsLocalInference:
    def test_ollama_is_local(self):
        assert egress.is_local_inference("ollama") is True
        assert egress.is_local_inference("Ollama") is True

    def test_loopback_api_base_is_local(self):
        assert egress.is_local_inference(
            "openai", "http://localhost:8000/v1") is True
        assert egress.is_local_inference(
            "openai", "http://127.0.0.1:1234/v1") is True

    def test_cloud_is_not_local(self):
        assert egress.is_local_inference("anthropic") is False
        assert egress.is_local_inference(
            "openai", "https://api.openai.com/v1") is False

    def test_none_provider_is_not_local(self):
        assert egress.is_local_inference("", None) is False
        assert egress.is_local_inference(None, None) is False


class TestLoopbackSafeGet:
    def test_loopback_bypasses_proxy_env(self, monkeypatch):
        captured = {}

        class _FakeSession:
            def __init__(self):
                self.trust_env = True

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get(self, url, timeout=None):
                captured["trust_env"] = self.trust_env
                captured["url"] = url
                return "session-response"

        import requests
        monkeypatch.setattr(requests, "Session", _FakeSession)
        out = egress.loopback_safe_get("http://localhost:11434/api/tags",
                                       timeout=2)
        assert out == "session-response"
        assert captured["trust_env"] is False

    def test_remote_keeps_proxy_env(self, monkeypatch):
        captured = {}

        import requests
        def _fake_get(self, url, timeout=None):
            captured["url"] = url
            assert self.trust_env
            return "get-response"

        monkeypatch.setattr(requests.Session, "get", _fake_get)
        out = egress.loopback_safe_get("https://ollama.corp/api/tags",
                                       timeout=2)
        assert out == "get-response"
        assert captured["url"] == "https://ollama.corp/api/tags"


class TestLoopbackSafePost:
    def test_loopback_bypasses_proxy_env(self, monkeypatch):
        captured = {}

        class _FakeSession:
            def __init__(self):
                self.trust_env = True

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def post(self, url, json=None, timeout=None):
                captured["trust_env"] = self.trust_env
                captured["json"] = json
                return "session-response"

        import requests
        monkeypatch.setattr(requests, "Session", _FakeSession)
        out = egress.loopback_safe_post(
            "http://localhost:11434/api/show",
            json={"model": "llama3"},
            timeout=2,
        )
        assert out == "session-response"
        assert captured == {
            "trust_env": False,
            "json": {"model": "llama3"},
        }


class TestOllamaOnlyProxiedHost:
    def test_no_proxy_augmented_without_chokepoint(self, stub_proxy,
                                                   monkeypatch):
        """Ollama-only config on a mandatory-proxy host: NO_PROXY must
        gain the loopback entries (or the SDK routes localhost through
        the corporate proxy), while HTTPS_PROXY stays untouched and no
        chokepoint proxy is brought up."""
        monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp:3128")
        monkeypatch.setenv("NO_PROXY", "169.254.169.254")
        cfg = _config(primary=_model(
            provider="ollama",
            model_name="llama3",
            api_base="http://localhost:11434/v1",
        ))
        egress.enable_llm_egress(cfg)
        no_proxy = os.environ["NO_PROXY"]
        assert "169.254.169.254" in no_proxy   # operator entry kept
        assert "localhost" in no_proxy
        assert "127.0.0.1" in no_proxy
        assert os.environ["HTTPS_PROXY"] == "http://proxy.corp:3128"
        assert stub_proxy == []                 # no chokepoint

    def test_loopback_path_snapshots_operator_env(self, stub_proxy,
                                                   monkeypatch):
        """The loopback-only NO_PROXY mutation must snapshot the
        operator's proxy env FIRST — operator_proxy_env() hands
        trusted subprocesses the operator's route, and pre-fix this
        path mutated without snapshotting so children inherited our
        augmented NO_PROXY."""
        monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp:3128")
        monkeypatch.setenv("NO_PROXY", "corp.example")
        cfg = _config(primary=_model(
            provider="ollama",
            model_name="llama3",
            api_base="http://localhost:11434/v1",
        ))
        egress.enable_llm_egress(cfg)
        assert "localhost" in os.environ["NO_PROXY"]  # mutated live env
        snap = egress.operator_proxy_env()
        assert snap["NO_PROXY"] == "corp.example"     # pristine snapshot
        assert snap["HTTPS_PROXY"] == "http://proxy.corp:3128"

    def test_no_mutation_without_operator_proxy(self, stub_proxy,
                                                monkeypatch):
        """Unproxied host: the Ollama-only path stays mutation-free."""
        for v in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY",
                  "http_proxy", "NO_PROXY", "no_proxy"):
            monkeypatch.delenv(v, raising=False)
        cfg = _config(primary=_model(
            provider="ollama",
            model_name="llama3",
            api_base="http://localhost:11434/v1",
        ))
        egress.enable_llm_egress(cfg)
        assert "NO_PROXY" not in os.environ
        assert "HTTPS_PROXY" not in os.environ
        assert stub_proxy == []


# ---------------------------------------------------------------------------
# derive_allowlist — Bedrock hosts
# ---------------------------------------------------------------------------


class TestDeriveAllowlistBedrock:

    @pytest.fixture(autouse=True)
    def _no_ambient_aws(self, monkeypatch):
        for var in ("AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE",
                    "RAPTOR_BEDROCK_PROFILE", "AWS_ENDPOINT_URL_BEDROCK",
                    "AWS_CONFIG_FILE"):
            monkeypatch.delenv(var, raising=False)

    def _bedrock_model(self, **kw):
        mc = _model(provider="bedrock",
                    model_name="anthropic.claude-sonnet-5")
        mc.api_key = None
        for k, v in kw.items():
            setattr(mc, k, v)
        return mc

    def test_mantle_entry_yields_endpoint_and_sts(self):
        cfg = _config(primary=self._bedrock_model(aws_region="us-east-1"))
        hosts = egress.derive_allowlist(cfg)
        assert "bedrock-mantle.us-east-1.api.aws" in hosts
        assert "sts.amazonaws.com" in hosts
        assert "sts.us-east-1.amazonaws.com" in hosts

    def test_runtime_entry_yields_runtime_host(self):
        cfg = _config(primary=self._bedrock_model(
            aws_region="eu-west-1", bedrock_api="runtime"))
        hosts = egress.derive_allowlist(cfg)
        assert "bedrock-runtime.eu-west-1.amazonaws.com" in hosts
        assert not any(h.startswith("bedrock-mantle") for h in hosts)

    def test_env_region_fallback(self, monkeypatch):
        monkeypatch.setenv("AWS_REGION", "us-west-2")
        cfg = _config(primary=self._bedrock_model())
        hosts = egress.derive_allowlist(cfg)
        assert "bedrock-mantle.us-west-2.api.aws" in hosts

    def test_endpoint_override_wins(self, monkeypatch):
        monkeypatch.setenv(
            "AWS_ENDPOINT_URL_BEDROCK", "https://bedrock-stub.test:9443",
        )
        cfg = _config(primary=self._bedrock_model(aws_region="us-east-1"))
        hosts = egress.derive_allowlist(cfg)
        assert "bedrock-stub.test" in hosts

    def test_endpoint_override_still_covers_sts(self, monkeypatch):
        """The override replaces the surface endpoint only — botocore
        still refreshes credentials through STS, so the STS hosts
        must ride the allowlist or every refresh 503s at the
        chokepoint."""
        monkeypatch.setenv(
            "AWS_ENDPOINT_URL_BEDROCK", "https://bedrock-stub.test:9443",
        )
        cfg = _config(primary=self._bedrock_model(aws_region="us-east-1"))
        hosts = egress.derive_allowlist(cfg)
        assert "sts.amazonaws.com" in hosts
        assert "sts.us-east-1.amazonaws.com" in hosts

    def test_endpoint_override_no_region_keeps_global_sts(
        self, monkeypatch, tmp_path,
    ):
        monkeypatch.setenv(
            "AWS_ENDPOINT_URL_BEDROCK", "https://bedrock-stub.test:9443",
        )
        monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "absent"))
        cfg = _config(primary=self._bedrock_model())
        hosts = egress.derive_allowlist(cfg)
        assert "bedrock-stub.test" in hosts
        assert "sts.amazonaws.com" in hosts
        assert not any(h.startswith("sts.") and h != "sts.amazonaws.com"
                       for h in hosts)

    def test_no_region_yields_no_guess(self, monkeypatch, tmp_path):
        """Unresolvable region → no invented host; the dispatcher's
        own no-region 503 carries the diagnostic."""
        monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "absent"))
        cfg = _config(primary=self._bedrock_model())
        hosts = egress.derive_allowlist(cfg)
        assert not any("bedrock" in h for h in hosts)

    def test_multi_region_entries_both_covered(self):
        cfg = _config(
            primary=self._bedrock_model(aws_region="us-east-1"),
            fallbacks=[self._bedrock_model(
                aws_region="eu-west-1", bedrock_api="runtime")],
        )
        hosts = egress.derive_allowlist(cfg)
        assert "bedrock-mantle.us-east-1.api.aws" in hosts
        assert "bedrock-runtime.eu-west-1.amazonaws.com" in hosts
        assert "sts.eu-west-1.amazonaws.com" in hosts


def test_no_proxy_augmentation_includes_imds():
    """IMDS rides NO_PROXY via _NO_PROXY_ONLY: link-local credential
    probes (botocore's IMDS token/credential requests) must never
    travel to an operator proxy, which denies them on every
    credential-chain resolution. Operational plane only — the
    chokepoint bypass check is asserted separately below."""
    out = egress._augment_no_proxy("corp.example")
    parts = [p.strip() for p in out.split(",")]
    assert "169.254.169.254" in parts
    assert out.startswith("corp.example")  # operator entries first


def test_imds_is_not_loopback():
    """IMDS is a credential-bearing metadata service, not a local
    service — it must NEVER bypass the chokepoint. It is deliberately
    absent from _LOCAL_BYPASS, so url_is_loopback()/loopback_safe_get()
    refuse it and the in-process proxy's allowlist never carries it;
    _NO_PROXY_ONLY grants only the operational NO_PROXY exemption."""
    assert not egress._is_loopback("169.254.169.254")
    assert not egress.url_is_loopback("http://169.254.169.254/latest/api")


def test_operator_no_proxy_imds_entry_preserved():
    """An operator who explicitly NO_PROXY-exempts IMDS keeps their
    entry first, with no duplicate appended."""
    out = egress._augment_no_proxy("169.254.169.254,corp.example")
    parts = [p.strip() for p in out.split(",")]
    assert parts[0] == "169.254.169.254"
    assert parts.count("169.254.169.254") == 1


def test_augment_child_no_proxy_adds_imds_only():
    """The child-env helper appends the operational-only entries and
    nothing else — loopback additions are the caller's decision."""
    out = egress.augment_child_no_proxy("internal.corp")
    parts = [p.strip() for p in out.split(",")]
    assert parts[0] == "internal.corp"      # existing entries first
    assert "169.254.169.254" in parts
    assert "localhost" not in parts
    assert "127.0.0.1" not in parts


def test_augment_child_no_proxy_deduplicates():
    out = egress.augment_child_no_proxy("169.254.169.254")
    assert out == "169.254.169.254"


class TestBringupFailurePolicy:
    """Chokepoint bring-up failure policy (``enable_llm_egress_or_degrade``).

    Pre-fix, any bring-up exception was swallowed with one WARNING at
    the ``LLMClient.__init__`` call site — invisible under raised log
    floors (quiet CLI modes), unrecorded in run artifacts, and with no
    way to make the chokepoint mandatory. The policy wrapper fails
    open LOUDLY by default and aborts under RAPTOR_LLM_EGRESS_STRICT.
    """

    NOTICE = "LLM egress proxy bring-up failed"

    @pytest.fixture
    def failing_bringup(self, monkeypatch):
        """Make proxy bring-up fail the way a bind failure would."""
        def boom(allowed_hosts, **kwargs):
            raise OSError("simulated bind failure")

        import core.sandbox.proxy as proxy_mod
        monkeypatch.setattr(proxy_mod, "get_proxy", boom)
        monkeypatch.delenv("RAPTOR_LLM_EGRESS_STRICT", raising=False)

    def test_strict_mode_aborts(self, failing_bringup, monkeypatch):
        monkeypatch.setenv("RAPTOR_LLM_EGRESS_STRICT", "1")
        cfg = _config(primary=_model(provider="anthropic"))
        with pytest.raises(egress.LLMEgressBringupError):
            egress.enable_llm_egress_or_degrade(cfg)
        # Aborted before any env mutation — no half-enabled state.
        assert "HTTPS_PROXY" not in os.environ

    def test_strict_falsy_spelling_fails_open(self, failing_bringup,
                                              monkeypatch):
        monkeypatch.setenv("RAPTOR_LLM_EGRESS_STRICT", "0")
        cfg = _config(primary=_model(provider="anthropic"))
        egress.enable_llm_egress_or_degrade(cfg)  # must not raise

    def test_default_fails_open_with_stderr_notice(self, failing_bringup,
                                                   capsys):
        cfg = _config(primary=_model(provider="anthropic"))
        egress.enable_llm_egress_or_degrade(cfg)  # must not raise
        err = capsys.readouterr().err
        assert self.NOTICE in err
        assert "falling back to direct outbound" in err
        # The escape hatch is named so the operator can act on it.
        assert "RAPTOR_LLM_EGRESS_STRICT" in err

    def test_stderr_notice_bypasses_raised_log_floor(self, failing_bringup,
                                                     capsys):
        """Quiet CLI modes raise the log floor past WARNING (e.g.
        raptor-llm-ask without --debug sets CRITICAL). The downgrade
        notice must still reach the operator surface."""
        import logging
        touched = [logging.getLogger(name)
                   for name in ("", "raptor", "core.llm.egress")]
        old_levels = [lg.level for lg in touched]
        try:
            for lg in touched:
                lg.setLevel(logging.CRITICAL)
            cfg = _config(primary=_model(provider="anthropic"))
            egress.enable_llm_egress_or_degrade(cfg)
        finally:
            for lg, level in zip(touched, old_levels):
                lg.setLevel(level)
        assert self.NOTICE in capsys.readouterr().err

    def test_stderr_notice_once_per_process(self, failing_bringup, capsys):
        """Per-client retries repeat the log/telemetry records, not the
        operator-surface line (every repeat carries the same fact)."""
        cfg = _config(primary=_model(provider="anthropic"))
        egress.enable_llm_egress_or_degrade(cfg)
        egress.enable_llm_egress_or_degrade(cfg)
        assert capsys.readouterr().err.count(self.NOTICE) == 1

    def test_degradation_recorded_in_telemetry(self, failing_bringup):
        """The downgrade lands in the run's llm-telemetry.jsonl sink so
        it is visible in run artifacts, not just scrollback."""
        from core.llm import telemetry

        records: list[dict] = []

        class _Sink:
            def record(self, rec: dict) -> None:
                records.append(rec)

        telemetry.set_sink(_Sink())
        try:
            cfg = _config(primary=_model(provider="anthropic"))
            egress.enable_llm_egress_or_degrade(cfg)
        finally:
            telemetry.set_sink(None)
        degraded = [r for r in records if r.get("event") == "egress_degraded"]
        assert len(degraded) == 1
        assert "simulated bind failure" in degraded[0]["error"]

    def test_success_path_unchanged(self, stub_proxy, monkeypatch, capsys):
        """Healthy bring-up behaves exactly like enable_llm_egress —
        even under strict mode — with no notice and no telemetry."""
        monkeypatch.setenv("RAPTOR_LLM_EGRESS_STRICT", "1")
        cfg = _config(primary=_model(provider="anthropic"))
        egress.enable_llm_egress_or_degrade(cfg)
        assert os.environ["HTTPS_PROXY"] == "http://127.0.0.1:51234"
        assert self.NOTICE not in capsys.readouterr().err


@pytest.mark.parametrize("name", ["HTTPS_PROXY", "all_proxy"])
@pytest.mark.parametrize("address", [
    "http://proxy.corp.example:99999", "http://ann:se/cret@proxy.corp.example:3128", "http://:3128",
    "htp://proxy.corp.example:3128", "http://ann%3Ax:secret@proxy.corp.example:3128"])
@pytest.mark.parametrize("start", [
    lambda: egress.enable_llm_egress_or_degrade(_config(primary=_model(provider="anthropic"))),
    lambda: egress.enable_llm_egress_for_model(_model(provider="anthropic"))])
def test_a_mistyped_proxy_address_stops_model_requests(monkeypatch, address, name, start):
    monkeypatch.delenv("RAPTOR_LLM_EGRESS_STRICT", raising=False)
    monkeypatch.setenv(name, address)
    with pytest.raises(egress.LLMProxyAddressError, match="no model request is sent") as stopped:
        start()
    text = str(stopped.value)
    assert text.count("Correct HTTPS_PROXY/ALL_PROXY/HTTP_PROXY") == 1
    assert not any(part in text for part in ("cret", "ann", "corp.example"))
    assert os.environ[name] == address


def test_a_provider_made_directly_checks_the_proxy_address(monkeypatch):
    from core.llm.providers import create_provider
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)  # It may name a model on this machine.
    monkeypatch.setenv("HTTPS_PROXY", "http://ann%3Ax:cret@proxy.corp.example:3128")
    with pytest.raises(egress.LLMProxyAddressError, match="no model request is sent"):
        create_provider(_model(provider="openai"))
    # A model on this machine is asked without the proxy.
    egress.require_valid_proxy_address(_model(provider="openai", api_base="http://127.0.0.1:9/v1"))


@pytest.mark.parametrize("address", ["https://proxy.corp.example:3128", "socks5://proxy.corp.example:1080"])
def test_another_kind_of_proxy_is_no_mistake(monkeypatch, capsys, address):
    from core.sandbox.proxy import _reset_for_tests
    _reset_for_tests()  # A proxy of an earlier test would keep the address that it started with.
    monkeypatch.delenv("RAPTOR_LLM_EGRESS_STRICT", raising=False)
    monkeypatch.setenv("HTTPS_PROXY", address)
    egress.enable_llm_egress_or_degrade(_config(primary=_model(provider="anthropic")))
    assert "falling back to direct outbound" in capsys.readouterr().err


class TestClientInitBringupPolicy:
    """The wrapper is wired into ``LLMClient.__init__`` (the pre-fix
    blanket handler lived there)."""

    @pytest.fixture
    def failing_bringup(self, monkeypatch):
        def boom(config):
            raise OSError("simulated bind failure")

        monkeypatch.setattr(egress, "enable_llm_egress", boom)
        monkeypatch.delenv("RAPTOR_LLM_EGRESS_STRICT", raising=False)

    def _llm_config(self) -> LLMConfig:
        return LLMConfig(
            primary_model=ModelConfig(
                provider="anthropic", model_name="test-primary",
                api_key="test-key",
            ),
            fallback_models=[],
            enable_caching=False,
        )

    def test_init_strict_aborts(self, failing_bringup, monkeypatch):
        from core.llm.client import LLMClient

        monkeypatch.setenv("RAPTOR_LLM_EGRESS_STRICT", "1")
        with pytest.raises(egress.LLMEgressBringupError):
            LLMClient(self._llm_config())

    def test_init_default_fails_open_loudly(self, failing_bringup, capsys):
        from core.llm.client import LLMClient

        client = LLMClient(self._llm_config())  # must not raise
        assert client.config.primary_model is not None
        err = capsys.readouterr().err
        assert TestBringupFailurePolicy.NOTICE in err


class TestEnableForModel:
    """``enable_llm_egress_for_model`` — the single-model chokepoint
    entry for consumers that build providers directly via
    ``create_provider`` (cve-diff's ResilientLLMClient)."""

    def test_single_model_enables_chokepoint(self, stub_proxy):
        egress.enable_llm_egress_for_model(_model(provider="anthropic"))
        assert os.environ["HTTPS_PROXY"] == "http://127.0.0.1:51234"
        assert ["api.anthropic.com"] in stub_proxy

    def test_extra_hosts_join_allowlist(self, stub_proxy):
        egress.enable_llm_egress_for_model(
            _model(provider="anthropic"),
            extra_hosts=("api.osv.dev", "localhost", ""),
        )
        registered = {h for call in stub_proxy for h in call}
        assert "api.osv.dev" in registered
        # Loopback / empty entries never reach the proxy allowlist.
        assert "localhost" not in registered
        assert "" not in registered

    def test_extra_hosts_skipped_without_env_capture(self, stub_proxy):
        """A model that resolves to an empty allowlist (claudecode —
        subprocess transport) brings up nothing, so the caller's fetch
        hosts must NOT widen the (never-constructed) proxy allowlist."""
        egress.enable_llm_egress_for_model(
            _model(provider="claudecode"),
            extra_hosts=("api.osv.dev",),
        )
        assert stub_proxy == []
        assert "HTTPS_PROXY" not in os.environ

    def test_extra_hosts_union_when_already_enabled(self, stub_proxy):
        """When an earlier consumer already enabled the chokepoint, the
        single-model entry still registers the caller's fetch hosts —
        its UrllibClient lanes are captured by the existing env
        mutation all the same."""
        egress.enable_llm_egress(_config(primary=_model(provider="openai")))
        egress.enable_llm_egress_for_model(
            _model(provider="anthropic"),
            extra_hosts=("api.osv.dev",),
        )
        registered = {h for call in stub_proxy for h in call}
        assert {"api.openai.com", "api.anthropic.com",
                "api.osv.dev"} <= registered

    def test_bringup_failure_policy_applies(self, monkeypatch):
        def boom(allowed_hosts, **kwargs):
            raise OSError("simulated bind failure")

        import core.sandbox.proxy as proxy_mod
        monkeypatch.setattr(proxy_mod, "get_proxy", boom)
        monkeypatch.setenv("RAPTOR_LLM_EGRESS_STRICT", "1")
        with pytest.raises(egress.LLMEgressBringupError):
            egress.enable_llm_egress_for_model(_model(provider="anthropic"))

    def test_default_fails_open_loudly(self, monkeypatch, capsys):
        def boom(allowed_hosts, **kwargs):
            raise OSError("simulated bind failure")

        import core.sandbox.proxy as proxy_mod
        monkeypatch.setattr(proxy_mod, "get_proxy", boom)
        monkeypatch.delenv("RAPTOR_LLM_EGRESS_STRICT", raising=False)
        egress.enable_llm_egress_for_model(  # must not raise
            _model(provider="anthropic"),
        )
        assert TestBringupFailurePolicy.NOTICE in capsys.readouterr().err


class TestExtraHostRegistrationFailure:
    """A failure AFTER successful bring-up is not a bring-up downgrade:
    the chokepoint is live and keeps enforcing the allowlist, and the
    caller's extra fetch lanes fail closed at it. Pre-fix the handler
    reported "falling back to direct outbound. Allowlist enforcement
    disabled" — the opposite of the truth on this leg."""

    @pytest.fixture
    def failing_registration(self, monkeypatch):
        """Bring-up (model-allowlist get_proxy calls) succeeds; the
        extra-host registration (the call carrying the caller's fetch
        host) fails."""
        import core.sandbox.proxy as proxy_mod

        class _StubProxy:
            port = 51234

        calls: list[list[str]] = []

        def stub(allowed_hosts, **kwargs):
            hosts = list(allowed_hosts)
            calls.append(hosts)
            if "api.osv.dev" in hosts:
                raise OSError("simulated registration failure")
            return _StubProxy()

        monkeypatch.setattr(proxy_mod, "get_proxy", stub)
        monkeypatch.delenv("RAPTOR_LLM_EGRESS_STRICT", raising=False)
        return calls

    def test_message_states_chokepoint_live(
            self, failing_registration, capsys):
        egress.enable_llm_egress_for_model(  # must not raise
            _model(provider="anthropic"), extra_hosts=("api.osv.dev",))
        err = capsys.readouterr().err
        assert "chokepoint is active" in err
        assert "allowlist enforcement remains enabled" in err
        assert "fail closed" in err
        assert "api.osv.dev" in err
        # The pre-fix lie must be gone in both spellings.
        assert "falling back to direct outbound" not in err
        assert "enforcement disabled" not in err
        # And the chokepoint really is live on this leg: the env
        # capture from the successful bring-up stands.
        assert os.environ["HTTPS_PROXY"] == "http://127.0.0.1:51234"

    def test_strict_aborts_with_accurate_message(
            self, failing_registration, monkeypatch):
        monkeypatch.setenv("RAPTOR_LLM_EGRESS_STRICT", "1")
        with pytest.raises(egress.LLMEgressBringupError) as exc_info:
            egress.enable_llm_egress_for_model(
                _model(provider="anthropic"), extra_hosts=("api.osv.dev",))
        text = str(exc_info.value)
        assert "chokepoint is active" in text
        assert "api.osv.dev" in text
        assert "falling back" not in text

    def test_telemetry_event_is_truthful(self, failing_registration):
        from core.llm import telemetry

        records: list[dict] = []

        class _Sink:
            def record(self, rec: dict) -> None:
                records.append(rec)

        telemetry.set_sink(_Sink())
        try:
            egress.enable_llm_egress_for_model(
                _model(provider="anthropic"), extra_hosts=("api.osv.dev",))
        finally:
            telemetry.set_sink(None)
        events = [r for r in records
                  if r.get("event") == "egress_extra_hosts_failed"]
        assert len(events) == 1
        assert events[0]["hosts"] == "api.osv.dev"
        assert "simulated registration failure" in events[0]["error"]
        # No false "egress degraded" record lands on this leg.
        assert not [r for r in records if r.get("event") == "egress_degraded"]

    def test_stderr_notice_once_per_process(
            self, failing_registration, capsys):
        egress.enable_llm_egress_for_model(
            _model(provider="anthropic"), extra_hosts=("api.osv.dev",))
        # A second consumer re-registering: already-enabled chokepoint,
        # registration fails again — the log repeats, the operator
        # notice does not.
        egress.enable_llm_egress_for_model(
            _model(provider="anthropic"), extra_hosts=("api.osv.dev",))
        err = capsys.readouterr().err
        assert err.count("chokepoint is active") == 1


class TestEnableIsThreadSafe:

    def test_racing_first_callers_snapshot_operator_env_once(
        self, monkeypatch,
    ):
        """Concurrent first-callers must serialise: without the module
        lock, the check-then-act on ``_original_proxy_env`` let the
        losing thread snapshot the ALREADY-REWRITTEN loopback pointer
        as the operator proxy env, poisoning every trusted-subprocess
        env derived from operator_proxy_env()."""
        import threading
        import time

        monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp:3128")

        state_lock = threading.Lock()
        concurrent = 0
        max_concurrent = 0

        class _StubProxy:
            port = 51234

        def slow_get_proxy(allowed_hosts, **kwargs):
            nonlocal concurrent, max_concurrent
            with state_lock:
                concurrent += 1
                max_concurrent = max(max_concurrent, concurrent)
            # Widen the race window between the idempotency check and
            # the snapshot/env mutation.
            time.sleep(0.05)
            with state_lock:
                concurrent -= 1
            return _StubProxy()

        import core.sandbox.proxy as proxy_mod
        monkeypatch.setattr(proxy_mod, "get_proxy", slow_get_proxy)

        cfg = _config(primary=_model())  # anthropic default
        errors: list[BaseException] = []
        barrier = threading.Barrier(2)

        def call():
            try:
                barrier.wait(timeout=10)
                egress.enable_llm_egress(cfg)
            except BaseException as exc:  # noqa: BLE001 — surfaced below
                errors.append(exc)

        threads = [threading.Thread(target=call) for _ in range(2)]
        from core.testing.threads import retiring_threads

        with retiring_threads(threads, release=barrier.abort, timeout=30):
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
        assert errors == []
        # The enable transition ran one caller at a time.
        assert max_concurrent == 1
        # The snapshot holds the OPERATOR's route, never the loopback
        # rewrite the winning thread installed.
        snap = egress.operator_proxy_env()
        assert snap["HTTPS_PROXY"] == "http://proxy.corp:3128"
        assert egress._original_proxy_env == {
            "HTTPS_PROXY": "http://proxy.corp:3128",
        }
        # And the live env was rewritten exactly as before.
        assert os.environ["HTTPS_PROXY"] == "http://127.0.0.1:51234"
