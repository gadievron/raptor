"""Banner LLM line — transport resolution through the shared seam.

The banner's ``llm:`` line must report the transport a run would
actually resolve (the same decision ``raptor-resolve-mode`` and
``raptor-llm-ask --show-primary`` print), not a parallel env-key
scan: key-less transports — Bedrock signing via the AWS credential
chain — carry no API key in env or config, and the scan alone
reported "no external LLM configured" for a working orchestrator.

Hermetic: the resolution seam and the credential-chain classifier
are monkeypatched (no AWS access, no HTTP), and HOME is pinned to a
tmp dir so no operator models.json leaks in.
"""

from __future__ import annotations

import json
import sys

import pytest

from core.llm import config as llm_config
from core.startup import init as startup_init


from types import ModuleType
from core.testing.module_bindings import patch_module_attribute

_discovery_imports = ModuleType("discovery_fixture_imports")


@pytest.fixture(autouse=True)
def _owned_discovery_imports(monkeypatch):
    import core.llm.config as owner
    import core.llm.detection as detection
    from core.testing.llm_state import scoped_claudecode_discovery

    with scoped_claudecode_discovery(owner, detection) as imports:
        try:
            monkeypatch.setitem(globals(), "_discovery_imports", imports)
            yield
        finally:
            monkeypatch.undo()



@pytest.fixture(autouse=True)
def _no_offline_setting(monkeypatch):
    for setting in ("RAPTOR_SEMGREP_OFFLINE", "RAPTOR_CODEQL_OFFLINE"):
        monkeypatch.delenv(setting, raising=False)


@pytest.fixture
def isolated_home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    # check_llm honours RAPTOR_CONFIG (conftest pins it at a
    # nonexistent path); these tests exercise the HOME-default
    # location, so route the override at the isolated home's config.
    monkeypatch.setenv(
        "RAPTOR_CONFIG",
        str(tmp_path / ".config" / "raptor" / "models.json"),
    )
    for var in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY",
                "MISTRAL_API_KEY", "AWS_BEARER_TOKEN_BEDROCK"):
        monkeypatch.delenv(var, raising=False)
    patch_module_attribute(monkeypatch, _discovery_imports, 'shutil', 'which', lambda _bin: None)
    patch_module_attribute(monkeypatch, startup_init, 'shutil', 'which', lambda _bin: None)
    return tmp_path


# ---------------------------------------------------------------------------
# _resolve_primary_transport — the seam adapter
# ---------------------------------------------------------------------------

def test_delegates_to_shared_seam_offline(isolated_home, monkeypatch) -> None:
    seen: dict[str, bool] = {}

    def fake_resolve(
        prefer: list[str] | None = None, *, offline: bool = False,
    ) -> llm_config.ModelConfig:
        seen["offline"] = offline
        return llm_config.ModelConfig(
            provider="bedrock", model_name="anthropic.claude-x",
        )

    monkeypatch.setattr(
        llm_config, "_get_default_primary_model", fake_resolve,
    )
    monkeypatch.setattr(
        startup_init, "_bedrock_auth_source", lambda has_bearer: "iam-role",
    )
    assert startup_init._resolve_primary_transport() == (
        "bedrock", "anthropic.claude-x", "iam-role",
    )
    assert seen == {"offline": True}


def test_none_when_seam_resolves_nothing(isolated_home, monkeypatch) -> None:
    monkeypatch.setattr(
        llm_config, "_get_default_primary_model",
        lambda prefer=None, *, offline=False: None,
    )
    assert startup_init._resolve_primary_transport() is None


def test_claudecode_providers_map_to_none(isolated_home, monkeypatch) -> None:
    for provider in ("claudecode", "claudecode-resumable"):
        monkeypatch.setattr(
            llm_config, "_get_default_primary_model",
            lambda prefer=None, *, offline=False, _p=provider:
                llm_config.ModelConfig(provider=_p, model_name="m"),
        )
        assert startup_init._resolve_primary_transport() is None


def test_seam_errors_are_swallowed(isolated_home, monkeypatch) -> None:
    def boom(prefer: list[str] | None = None, *, offline: bool = False):
        raise RuntimeError("resolution broke")

    monkeypatch.setattr(llm_config, "_get_default_primary_model", boom)
    assert startup_init._resolve_primary_transport() is None


def test_keyed_provider_uses_key_source_vocabulary(
    isolated_home, monkeypatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    monkeypatch.setattr(
        llm_config, "_get_default_primary_model",
        lambda prefer=None, *, offline=False: llm_config.ModelConfig(
            provider="anthropic", model_name="claude-opus-4", api_key="k",
        ),
    )
    assert startup_init._resolve_primary_transport() == (
        "anthropic", "claude-opus-4", "via ANTHROPIC_API_KEY",
    )


# ---------------------------------------------------------------------------
# _bedrock_auth_source — label only, never a secret or host detail
# ---------------------------------------------------------------------------

def _patch_chain(monkeypatch, status: str) -> None:
    monkeypatch.setattr(
        "core.startup.aws_imds._classify_chain",
        lambda env: (status, "default", "detail"),
    )


def test_bearer_label(isolated_home, monkeypatch) -> None:
    assert startup_init._bedrock_auth_source(True) == "bearer token"
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "t")
    assert startup_init._bedrock_auth_source(False) == "bearer token"


@pytest.mark.parametrize(
    ("status", "label"),
    [
        ("imds", "iam-role"),
        ("non-imds", "aws credentials"),
        ("unknown", "aws credential chain"),
        ("unparseable", "aws credential chain"),
    ],
)
def test_chain_status_labels(
    isolated_home, monkeypatch, status: str, label: str,
) -> None:
    _patch_chain(monkeypatch, status)
    assert startup_init._bedrock_auth_source(False) == label


def test_chain_classifier_errors_degrade_to_generic_label(
    isolated_home, monkeypatch,
) -> None:
    def boom(env):
        raise OSError("unreadable config")

    monkeypatch.setattr("core.startup.aws_imds._classify_chain", boom)
    assert startup_init._bedrock_auth_source(False) == "aws credential chain"


# ---------------------------------------------------------------------------
# check_llm — banner integration
# ---------------------------------------------------------------------------

def test_check_llm_prints_seam_resolved_primary(
    isolated_home, monkeypatch,
) -> None:
    monkeypatch.setattr(
        startup_init, "_resolve_primary_transport",
        lambda: ("bedrock", "anthropic.claude-x", "iam-role"),
    )
    lines, warnings = startup_init.check_llm()
    assert lines[0] == "   llm: bedrock/anthropic.claude-x (primary, iam-role)"
    assert warnings == []


def test_check_llm_keeps_no_external_when_seam_empty(
    isolated_home, monkeypatch,
) -> None:
    monkeypatch.setattr(
        startup_init, "_resolve_primary_transport", lambda: None,
    )
    lines, _warnings = startup_init.check_llm()
    assert lines == ["   llm: no external LLM configured"]


def test_check_llm_parses_commented_models_json(
    isolated_home, monkeypatch,
) -> None:
    cfg_dir = isolated_home / ".config" / "raptor"
    cfg_dir.mkdir(parents=True)
    cfg = cfg_dir / "models.json"
    cfg.write_text(
        '{\n'
        '  // primary for API work\n'
        '  "models": [\n'
        '    {"provider": "bedrock", "model": "anthropic.claude-x"},\n'
        '    {"provider": "gemini", "model": "gemini-x",'
        ' "role": "fallback", "api_key": "k"}\n'
        '  ]\n'
        '}\n',
        encoding="utf-8",
    )
    cfg.chmod(0o600)
    monkeypatch.setattr(
        startup_init, "_resolve_primary_transport",
        lambda: ("bedrock", "anthropic.claude-x", "iam-role"),
    )
    monkeypatch.setattr(startup_init, "_validator_available", lambda: False)
    lines, _warnings = startup_init.check_llm()
    assert lines[0] == "   llm: bedrock/anthropic.claude-x (primary, iam-role)"
    assert "        gemini/gemini-x (fallback, via models.json)" in lines


def test_check_llm_env_key_primary_not_listed_twice(
    isolated_home, monkeypatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    monkeypatch.setattr(
        startup_init, "_resolve_primary_transport",
        lambda: ("anthropic", "claude-opus-4", "via ANTHROPIC_API_KEY"),
    )
    monkeypatch.setattr(startup_init, "_validator_available", lambda: False)
    lines, _warnings = startup_init.check_llm()
    assert lines[0] == (
        "   llm: anthropic/claude-opus-4 (primary, via ANTHROPIC_API_KEY)"
    )
    assert sum("anthropic" in line for line in lines) == 1


def test_check_llm_defaulted_config_entry_not_listed_twice(
    isolated_home, monkeypatch,
) -> None:
    # Config entry with no explicit "model": the seam fills in the
    # concrete model name for the primary line; the raw entry must
    # not surface again as an "unknown" fallback.
    cfg_dir = isolated_home / ".config" / "raptor"
    cfg_dir.mkdir(parents=True)
    cfg = cfg_dir / "models.json"
    cfg.write_text(
        '{"models": [{"provider": "anthropic", "api_key": "k"}]}\n',
        encoding="utf-8",
    )
    cfg.chmod(0o600)
    monkeypatch.setattr(
        startup_init, "_resolve_primary_transport",
        lambda: ("anthropic", "claude-opus-4-6", "via models.json"),
    )
    monkeypatch.setattr(startup_init, "_validator_available", lambda: False)
    lines, _warnings = startup_init.check_llm()
    assert lines[0] == (
        "   llm: anthropic/claude-opus-4-6 (primary, via models.json)"
    )
    assert sum("anthropic" in line for line in lines) == 1
    assert not any("unknown" in line for line in lines)


def test_check_llm_escapes_hostile_config_values(
    isolated_home, monkeypatch,
) -> None:
    # models.json values render into the terminal banner - the same
    # operator-config trust class as the env values check_environment
    # escapes with an explicit rationale: ANSI blanks the terminal,
    # CR/LF splits lines.
    cfg_dir = isolated_home / ".config" / "raptor"
    cfg_dir.mkdir(parents=True)
    cfg = cfg_dir / "models.json"
    cfg.write_text(
        '{"models": ['
        r'{"provider": "bed\u001b[2Jrock", "model": "claude\r\nX"},'
        r'{"provider": "gemini", "model": "gem\u001b[2Jini-x",'
        r' "role": "fall\u001b[2Jback", "api_key": "k"}'
        ']}\n',
        encoding="utf-8",
    )
    cfg.chmod(0o600)
    monkeypatch.setattr(
        startup_init, "_resolve_primary_transport",
        lambda: ("bed\x1b[2Jrock", "claude\r\nX", "via models.json"),
    )
    monkeypatch.setattr(startup_init, "_validator_available",
                        lambda: False)
    lines, _warnings = startup_init.check_llm()
    banner = "\n".join(lines)
    assert "\x1b" not in banner
    assert "\r" not in banner
    assert "\\x1b" in banner  # escaped literal, value still visible
    assert "gem\\x1b[2Jini-x (fall\\x1b[2Jback" in banner


@pytest.mark.parametrize("own_key", ["", "own"])
def test_the_start_check_keeps_an_environment_key_from_a_local_server(
    isolated_home, monkeypatch, own_key,
) -> None:
    cfg = isolated_home / ".config" / "raptor" / "models.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(
        '{"models": [{"provider": "openai", "model": "main", "api_key": "k",'
        ' "api_base": "https://gateway.example.com/v1", "role": "code"},'
        '{"provider": "mistral", "model": "near", "role": "fallback",'
        f' "api_key": "{own_key}", "api_base": "http://127.0.0.1:9/v1"}}]}}\n',
        encoding="utf-8",
    )
    cfg.chmod(0o600)
    monkeypatch.setenv("MISTRAL_API_KEY", "from-the-environment")
    monkeypatch.setattr(startup_init, "_resolve_primary_transport",
                        lambda: ("openai", "main", "via models.json"))
    tested = []
    monkeypatch.setattr(startup_init, "_test_key",
                        lambda provider, key, _base: tested.append((provider, key)) or True)
    monkeypatch.setattr(startup_init, "_validator_available", lambda: True)
    lines, warnings = startup_init.check_llm()
    assert sorted(tested) == [("mistral", own_key)][:bool(own_key)] + [("openai", "k")]
    assert "        mistral/near (fallback, local)" in lines
    assert warnings == []


@pytest.mark.parametrize("setting", ["RAPTOR_SEMGREP_OFFLINE", "RAPTOR_CODEQL_OFFLINE"])
@pytest.mark.parametrize("has_requests", [True, False])
def test_check_llm_does_not_test_keys_offline(
    isolated_home, monkeypatch, setting, has_requests,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    monkeypatch.setenv(setting, "1")
    monkeypatch.setattr(
        startup_init, "_resolve_primary_transport",
        lambda: ("anthropic", "claude-opus-4", "via ANTHROPIC_API_KEY"),
    )
    monkeypatch.setattr(startup_init, "_validator_available", lambda: has_requests)
    tested = []
    monkeypatch.setattr(startup_init, "_test_key", lambda *args: tested.append(args))
    lines, warnings = startup_init.check_llm()
    assert tested == []
    assert warnings == []
    assert lines == [
        "   llm: anthropic/claude-opus-4 (primary, via ANTHROPIC_API_KEY)",
        "        API keys not tested (offline setting)",
    ]


def test_check_llm_offline_without_a_key_says_nothing_about_keys(
    isolated_home, monkeypatch,
) -> None:
    monkeypatch.setenv("RAPTOR_SEMGREP_OFFLINE", "1")
    monkeypatch.setattr(
        startup_init, "_resolve_primary_transport",
        lambda: ("ollama", "llama3:8b", "local"),
    )
    lines, warnings = startup_init.check_llm()
    assert lines == ["   llm: ollama/llama3:8b (primary, local)"]
    assert warnings == []


@pytest.mark.parametrize("provider, api_base, tested", [
    ("openai", "http://127.0.0.1:8000/v1", True),
    ("mistral", "http://[::1]:8000/v1", True),
    ("ollama", None, True),
    ("ollama", "http://192.0.2.5:11434", False),
    ("openai", "http://127.models.example:8000/v1", False),
    ("openai", None, False),
    # A key for these is only ever tested at the provider.
    ("anthropic", None, False),
    ("gemini", None, False),
])
def test_check_llm_offline_tests_only_keys_of_a_server_on_this_machine(
    isolated_home, monkeypatch, provider, api_base, tested,
) -> None:
    config = isolated_home / ".config" / "raptor" / "models.json"
    config.parent.mkdir(parents=True)
    config.write_text(json.dumps({"models": [
        {"provider": provider, "model": "m", "api_key": "k", "api_base": api_base}]}))
    config.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CODEQL_OFFLINE", "1")
    monkeypatch.setattr(startup_init, "_resolve_primary_transport",
                        lambda: (provider, "m", "via models.json"))
    monkeypatch.setattr(startup_init, "_validator_available", lambda: True)
    asked = []
    monkeypatch.setattr(startup_init, "_test_key", lambda *args: asked.append(args) or True)
    lines, _warnings = startup_init.check_llm()
    assert asked == ([(provider, "k", api_base)] if tested else [])
    assert ("        API keys not tested (offline setting)" in lines) is not tested


@pytest.mark.parametrize("provider", ["openai", "ollama"])
def test_key_test_on_this_machine_uses_no_proxy_and_no_redirect_offline(
    monkeypatch, provider,
) -> None:
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading

    asked = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            asked.append(self.path)
            self.send_response(302 if len(asked) == 1 else 200)
            self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY"):
            monkeypatch.setenv(name, "http://127.0.0.1:9")
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv("RAPTOR_SEMGREP_OFFLINE", "1")
        base = f"http://127.0.0.1:{server.server_port}"
        assert startup_init._test_key(provider, "k", base) is False
        assert asked == ["/api/tags" if provider == "ollama" else "/v1/models"]
        assert startup_init._test_key(provider, "k", base) is True
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("named, used", [
    (("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"), "REQUESTS_CA_BUNDLE"),
    (("CURL_CA_BUNDLE",), "CURL_CA_BUNDLE"),
])
def test_key_test_on_this_machine_uses_the_named_certificate_file(
    monkeypatch, tmp_path, named, used,
) -> None:
    for name in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        monkeypatch.delenv(name, raising=False)
    for name in named:
        monkeypatch.setenv(name, str(tmp_path / name))
    # The missing file is reported before any connection is made.
    with pytest.raises(OSError, match=f"invalid path: .*/{used}$"):
        startup_init._test_key("openai", "k", "https://127.0.0.1:9/v1")


def test_check_llm_a_missing_package_is_no_rejected_key(isolated_home, monkeypatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    monkeypatch.setattr(
        startup_init, "_resolve_primary_transport",
        lambda: ("anthropic", "claude-opus-4", "via ANTHROPIC_API_KEY"))
    monkeypatch.setitem(sys.modules, "requests", None)  # importing it now fails
    lines, warnings = startup_init.check_llm()
    assert lines[0].startswith("   llm: anthropic/claude-opus-4 (primary")
    [said] = [text for text in warnings if "key" in text]
    assert "pip install requests" in said
    assert "failed" not in said
