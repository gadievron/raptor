"""Tests for config file reading, model defaulting, and migration detection."""

from core.testing.module_registry import mock_module_registry

import json
import os
from unittest.mock import patch

import pytest


from core.llm.config import (
    _get_best_thinking_model,
    _get_configured_models,
    _get_default_fallback_models,
    _model_config_from_entry,
)
from core.llm.model_data import MODEL_COSTS, MODEL_LIMITS, PROVIDER_DEFAULT_MODELS


from types import ModuleType
from core.testing.module_bindings import mock_module_attribute

_discovery_imports = ModuleType("discovery_fixture_imports")


@pytest.fixture(autouse=True)
def _owned_discovery_imports(monkeypatch):
    import core.llm.detection as owner
    import importlib.metadata
    from core.testing.module_views import scoped_function_imports

    with scoped_function_imports(owner, ('_check_litellm_installed',), {'importlib.metadata': importlib.metadata}) as imports:
        try:
            monkeypatch.setitem(globals(), "_discovery_imports", imports)
            yield
        finally:
            monkeypatch.undo()



@pytest.fixture(autouse=True)
def _restore_llm_caches(monkeypatch):
    """Own cold selection and detection caches instead of exposing caller entries."""
    import core.llm.config as cfg
    import core.llm.detection as det
    from core.testing.llm_state import isolated_llm_resolution

    with isolated_llm_resolution(cfg, det):
        try:
            yield
        finally:
            monkeypatch.undo()


@pytest.fixture(autouse=True)
def _hermetic_env(monkeypatch, tmp_path):
    """Strip ambient provider env signals and pin the Anthropic model
    resolver for every test in this file.

    Two host-dependences this kills:

    * ``_warn_unusable_keys`` iterates EVERY provider env key, and the
      TestWarnUnusableKeys assertions read ``warning.call_args`` (the
      LAST call) — an ambient key (e.g. MISTRAL_API_KEY with the
      openai SDK patched unavailable) made the last warning a
      different provider's and flipped both the warns and the
      no-warning tests. Same scrub-family precedent as the dispatcher
      conftest (core/llm/dispatcher/tests/conftest.py).
    * ``_get_configured_models`` routes anthropic entries through
      ``resolve_anthropic``, which lazily fetches the live
      ``/v1/models`` inventory (5 s timeout) whenever an entry
      carries an api_key — the config-reading fixtures here do. Pin
      the resolver to identity so no unit test in this file can emit
      a network call (or pay the timeout) from a keyed host.
    """
    # Default discovery and migrations must stay inside the test's own home.
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.delenv("RAPTOR_CONFIG", raising=False)
    monkeypatch.setattr("core.llm.detection._get_available_ollama_models", lambda: [])
    monkeypatch.setattr("core.llm.config._get_available_ollama_models", lambda: [])
    for var in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY",
                "MISTRAL_API_KEY", "AWS_BEARER_TOKEN_BEDROCK",
                "RAPTOR_LLM_SOCKET"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(
        "core.llm.model_resolution.resolve_anthropic",
        lambda name, api_key: name,
    )


@pytest.fixture(autouse=True)
def _owned_models_config_metadata(
    _hermetic_env, _restore_llm_caches, _owned_discovery_imports, tmp_path,
):
    """Retire healthy metadata only for this case's synthetic configurations."""
    from core.testing.key_metadata import _owned_test_key_metadata

    with _owned_test_key_metadata(tmp_path):
        yield


class TestGetConfiguredModels:
    """Test config file reading with various formats."""

    def test_dict_format_with_models_key(self, tmp_path):
        """Accept {"models": [...]} format."""
        config = tmp_path / "models.json"
        config.write_text(json.dumps({
            "models": [
                {"provider": "anthropic", "model": "claude-opus-4-6"}
            ]
        }))
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(config)}):
            result = _get_configured_models()
        assert len(result) == 1
        assert result[0]["provider"] == "anthropic"

    def test_bare_list_format(self, tmp_path):
        """Accept bare [...] format."""
        config = tmp_path / "models.json"
        config.write_text(json.dumps([
            {"provider": "openai", "model": "gpt-5.2"}
        ]))
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(config)}):
            result = _get_configured_models()
        assert len(result) == 1
        assert result[0]["provider"] == "openai"

    def test_strips_line_comments(self, tmp_path):
        """Strip // comments before parsing."""
        config = tmp_path / "models.json"
        config.write_text(
            '// This is a comment\n'
            '{\n'
            '  // Another comment\n'
            '  "models": [\n'
            '    {"provider": "anthropic", "model": "claude-opus-4-6"}\n'
            '  ]\n'
            '}\n'
        )
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(config)}):
            result = _get_configured_models()
        assert len(result) == 1

    def test_empty_file_returns_empty(self, tmp_path):
        """Empty file returns empty list."""
        config = tmp_path / "models.json"
        config.write_text("")
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(config)}):
            result = _get_configured_models()
        assert result == []

    def test_invalid_json_returns_empty(self, tmp_path):
        """Invalid JSON returns empty list, no crash."""
        config = tmp_path / "models.json"
        config.write_text("{not valid json")
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(config)}):
            result = _get_configured_models()
        assert result == []

    def test_missing_file_returns_empty(self):
        """Missing file returns empty list."""
        with patch.dict(os.environ, {"RAPTOR_CONFIG": "/nonexistent/path/models.json"}):
            result = _get_configured_models()
        assert result == []

    def test_non_list_models_returns_empty(self, tmp_path):
        """models key that isn't a list returns empty."""
        config = tmp_path / "models.json"
        config.write_text(json.dumps({"models": "not a list"}))
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(config)}):
            result = _get_configured_models()
        assert result == []

    def test_preserves_all_fields(self, tmp_path):
        """All config fields are preserved."""
        config = tmp_path / "models.json"
        entry = {
            "provider": "anthropic",
            "model": "claude-opus-4-6",
            "api_key": "sk-ant-test",
            "role": "analysis",
            "max_context": 500000,
            "max_output": 16000,
            "timeout": 300,
        }
        config.write_text(json.dumps({"models": [entry]}))
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(config)}):
            result = _get_configured_models()
        assert result[0] == entry


class TestProviderDefaultModels:
    """Test that provider defaults are the best models."""

    def test_anthropic_defaults_to_opus(self):
        assert PROVIDER_DEFAULT_MODELS["anthropic"] == "claude-opus-4-6"

    def test_openai_defaults_to_gpt54(self):
        assert PROVIDER_DEFAULT_MODELS["openai"] == "gpt-5.4"

    def test_gemini_defaults_to_pro(self):
        assert PROVIDER_DEFAULT_MODELS["gemini"] == "gemini-2.5-pro"

    def test_all_defaults_have_costs(self):
        """Every default model should be in MODEL_COSTS."""
        for provider, model in PROVIDER_DEFAULT_MODELS.items():
            assert model in MODEL_COSTS, f"Default {provider} model '{model}' not in MODEL_COSTS"

    def test_all_defaults_have_limits(self):
        """Every default model should be in MODEL_LIMITS."""
        for provider, model in PROVIDER_DEFAULT_MODELS.items():
            assert model in MODEL_LIMITS, f"Default {provider} model '{model}' not in MODEL_LIMITS"


class TestModelDefaulting:
    """Test that provider-without-model defaults correctly."""

    def test_anthropic_without_model_gets_opus(self, tmp_path):
        """Config with just provider defaults to best model."""
        config = tmp_path / "models.json"
        config.write_text(json.dumps([
            {"provider": "anthropic", "api_key": "sk-ant-test"}
        ]))
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(config)}):
            import core.llm.config as cfg
            cfg._thinking_model_checked = False
            cfg._cached_thinking_model = None
            result = _get_best_thinking_model()
        assert result is not None
        assert result.model_name == "claude-opus-4-6"
        assert result.api_key == "sk-ant-test"

    def test_openai_without_model_gets_gpt54(self, tmp_path):
        config = tmp_path / "models.json"
        config.write_text(json.dumps([
            {"provider": "openai", "api_key": "sk-test"}
        ]))
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(config)}):
            import core.llm.config as cfg
            cfg._thinking_model_checked = False
            cfg._cached_thinking_model = None
            result = _get_best_thinking_model()
        assert result is not None
        assert result.model_name == "gpt-5.4"

    def test_api_key_falls_back_to_env_var(self, tmp_path):
        """Config without api_key uses env var."""
        config = tmp_path / "models.json"
        config.write_text(json.dumps([
            {"provider": "anthropic", "model": "claude-opus-4-6"}
        ]))
        with patch.dict(os.environ, {
            "RAPTOR_CONFIG": str(config),
            "ANTHROPIC_API_KEY": "sk-ant-from-env",
        }):
            import core.llm.config as cfg
            cfg._thinking_model_checked = False
            cfg._cached_thinking_model = None
            result = _get_best_thinking_model()
        assert result is not None
        assert result.api_key == "sk-ant-from-env"


class TestTimeoutFromConfig:
    """Test that timeout flows through from config file."""

    def test_custom_timeout_preserved(self, tmp_path):
        config = tmp_path / "models.json"
        config.write_text(json.dumps([
            {"provider": "anthropic", "model": "claude-opus-4-6",
             "api_key": "sk-test", "timeout": 300}
        ]))
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(config)}):
            import core.llm.config as cfg
            cfg._thinking_model_checked = False
            cfg._cached_thinking_model = None
            result = _get_best_thinking_model()
        assert result is not None
        assert result.timeout == 300

    def test_default_timeout_is_120(self, tmp_path):
        config = tmp_path / "models.json"
        config.write_text(json.dumps([
            {"provider": "anthropic", "model": "claude-opus-4-6",
             "api_key": "sk-test"}
        ]))
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(config)}):
            import core.llm.config as cfg
            cfg._thinking_model_checked = False
            cfg._cached_thinking_model = None
            result = _get_best_thinking_model()
        assert result is not None
        assert result.timeout == 120


class TestMigrationDetection:
    """Test LiteLLM migration guidance."""

    def test_prints_guidance_when_old_exists_new_missing(self, tmp_path, capsys):
        """Should print guidance when old config exists but new doesn't."""
        old_config = tmp_path / ".config" / "litellm" / "config.yaml"
        old_config.parent.mkdir(parents=True)
        old_config.write_text("model_list: []")

        from core.llm.detection import _check_litellm_migration
        with patch("core.llm.detection.Path.home", return_value=tmp_path):
            _check_litellm_migration()

        captured = capsys.readouterr()
        assert "LiteLLM is no longer used" in captured.out

    def test_no_guidance_when_both_exist(self, tmp_path, capsys):
        """Should not print when both configs exist."""
        old_config = tmp_path / ".config" / "litellm" / "config.yaml"
        old_config.parent.mkdir(parents=True)
        old_config.write_text("model_list: []")

        new_config = tmp_path / ".config" / "raptor" / "models.json"
        new_config.parent.mkdir(parents=True)
        new_config.write_text("[]")

        from core.llm.detection import _check_litellm_migration
        with patch("core.llm.detection.Path.home", return_value=tmp_path):
            _check_litellm_migration()

        captured = capsys.readouterr()
        assert captured.out == ""

    def test_no_guidance_when_neither_exists(self, tmp_path, capsys):
        """Should not print when no configs exist."""
        from core.llm.detection import _check_litellm_migration
        with patch("core.llm.detection.Path.home", return_value=tmp_path):
            _check_litellm_migration()

        captured = capsys.readouterr()
        assert captured.out == ""


class TestMigrationGuidanceAlwaysRuns:
    """The guidance check runs whether or not litellm is installed.

    ``detect_llm_availability`` must call ``_check_litellm_migration``
    even when litellm is present, so a swallowed auto-migration
    failure still surfaces the manual instructions."""

    def _detect_with(self, monkeypatch, litellm_installed):
        from core.llm import detection
        calls = []
        monkeypatch.setattr(
            detection, "_check_litellm_installed",
            lambda: litellm_installed,
        )
        monkeypatch.setattr(
            detection, "_check_litellm_migration",
            lambda: calls.append("migration-check"),
        )
        monkeypatch.setattr(detection, "_warn_unusable_keys", lambda: None)
        monkeypatch.setattr(
            detection, "_get_available_ollama_models", lambda: [],
        )
        monkeypatch.setattr(detection, "_cached_llm_availability", None)
        detection.detect_llm_availability()
        return calls

    def test_migration_check_runs_when_litellm_found(self, monkeypatch):
        assert self._detect_with(monkeypatch, True) == ["migration-check"]

    def test_migration_check_still_runs_when_litellm_absent(self, monkeypatch):
        assert self._detect_with(monkeypatch, False) == ["migration-check"]


try:
    import yaml  # noqa: F401 — availability probe for the @skipif gate below
    HAS_PYYAML = True
except ImportError:
    HAS_PYYAML = False


@pytest.mark.skipif(not HAS_PYYAML, reason="PyYAML not installed")
class TestAutoMigration:
    """Test auto-migration from LiteLLM YAML to RAPTOR JSON."""

    def _make_litellm_config(self, tmp_path, yaml_content):
        old = tmp_path / ".config" / "litellm" / "config.yaml"
        new = tmp_path / ".config" / "raptor" / "models.json"
        old.parent.mkdir(parents=True)
        old.write_text(yaml_content)
        return old, new

    def test_migrates_basic_config(self, tmp_path):
        from core.llm.detection import _try_auto_migrate
        old, new = self._make_litellm_config(tmp_path, """
model_list:
  - model_name: my-claude
    litellm_params:
      model: anthropic/claude-opus-4-6
      api_key: sk-ant-real-key
""")
        result = _try_auto_migrate(old, new)
        assert result is True
        assert new.exists()
        data = json.loads(new.read_text())
        assert len(data["models"]) == 1
        assert data["models"][0]["provider"] == "anthropic"
        assert data["models"][0]["model"] == "claude-opus-4-6"
        assert data["models"][0]["api_key"] == "sk-ant-real-key"

    def test_preserves_literal_api_keys(self, tmp_path):
        from core.llm.detection import _try_auto_migrate
        old, new = self._make_litellm_config(tmp_path, """
model_list:
  - model_name: gpt
    litellm_params:
      model: openai/gpt-5.2
      api_key: sk-literal-key-value
""")
        _try_auto_migrate(old, new)
        data = json.loads(new.read_text())
        assert data["models"][0]["api_key"] == "sk-literal-key-value"

    def test_env_var_keys_become_placeholders(self, tmp_path):
        from core.llm.detection import _try_auto_migrate
        old, new = self._make_litellm_config(tmp_path, """
model_list:
  - model_name: claude
    litellm_params:
      model: anthropic/claude-sonnet-4-6
      api_key: os.environ/ANTHROPIC_API_KEY
""")
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ANTHROPIC_API_KEY", None)
            _try_auto_migrate(old, new)
        data = json.loads(new.read_text())
        assert data["models"][0]["api_key"] == "${ANTHROPIC_API_KEY}"

    def test_env_var_keys_omitted_when_set(self, tmp_path):
        from core.llm.detection import _try_auto_migrate
        old, new = self._make_litellm_config(tmp_path, """
model_list:
  - model_name: claude
    litellm_params:
      model: anthropic/claude-sonnet-4-6
      api_key: os.environ/ANTHROPIC_API_KEY
""")
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-real"}):
            _try_auto_migrate(old, new)
        data = json.loads(new.read_text())
        assert "api_key" not in data["models"][0]

    def test_multiple_models_migrated(self, tmp_path):
        from core.llm.detection import _try_auto_migrate
        old, new = self._make_litellm_config(tmp_path, """
model_list:
  - model_name: claude
    litellm_params:
      model: anthropic/claude-opus-4-6
      api_key: key1
  - model_name: gpt
    litellm_params:
      model: openai/gpt-5.2
      api_key: key2
  - model_name: gemini
    litellm_params:
      model: gemini/gemini-2.5-pro
      api_key: key3
""")
        _try_auto_migrate(old, new)
        data = json.loads(new.read_text())
        assert len(data["models"]) == 3
        providers = [m["provider"] for m in data["models"]]
        assert "anthropic" in providers
        assert "openai" in providers
        assert "gemini" in providers

    def test_sets_chmod_600(self, tmp_path):
        from core.llm.detection import _try_auto_migrate
        old, new = self._make_litellm_config(tmp_path, """
model_list:
  - model_name: claude
    litellm_params:
      model: anthropic/claude-opus-4-6
      api_key: secret
""")
        _try_auto_migrate(old, new)
        mode = oct(new.stat().st_mode)[-3:]
        assert mode == "600"

    def test_does_not_modify_old_config(self, tmp_path):
        from core.llm.detection import _try_auto_migrate
        original_content = """
model_list:
  - model_name: claude
    litellm_params:
      model: anthropic/claude-opus-4-6
      api_key: key
"""
        old, new = self._make_litellm_config(tmp_path, original_content)
        old_mtime = old.stat().st_mtime
        _try_auto_migrate(old, new)
        assert old.read_text() == original_content
        assert old.stat().st_mtime == old_mtime

    def test_returns_false_without_pyyaml(self, tmp_path):
        from core.llm.detection import _try_auto_migrate
        old, new = self._make_litellm_config(tmp_path, "model_list: []")
        with mock_module_registry({"yaml": None}):
            result = _try_auto_migrate(old, new)
        assert result is False
        assert not new.exists()

    def test_returns_false_for_empty_model_list(self, tmp_path):
        from core.llm.detection import _try_auto_migrate
        old, new = self._make_litellm_config(tmp_path, "model_list: []")
        result = _try_auto_migrate(old, new)
        assert result is False

    def test_skips_entries_without_model(self, tmp_path):
        from core.llm.detection import _try_auto_migrate
        old, new = self._make_litellm_config(tmp_path, """
model_list:
  - model_name: broken
    litellm_params:
      api_key: key
  - model_name: valid
    litellm_params:
      model: anthropic/claude-opus-4-6
      api_key: key2
""")
        _try_auto_migrate(old, new)
        data = json.loads(new.read_text())
        assert len(data["models"]) == 1
        assert data["models"][0]["model"] == "claude-opus-4-6"

    def test_bedrock_entry_migrates(self, tmp_path):
        # Bedrock is a first-class provider downstream — migration
        # must carry its entries instead of dropping them.
        from core.llm.detection import _try_auto_migrate
        old, new = self._make_litellm_config(tmp_path, """
model_list:
  - model_name: bedrock-opus
    litellm_params:
      model: bedrock/anthropic.claude-opus-4-6
  - model_name: claude
    litellm_params:
      model: anthropic/claude-opus-4-6
""")
        result = _try_auto_migrate(old, new)
        assert result is True
        models = json.loads(new.read_text())["models"]
        providers = {m["provider"] for m in models}
        assert "bedrock" in providers
        assert "anthropic" in providers
        bedrock = next(m for m in models if m["provider"] == "bedrock")
        assert bedrock["model"] == "anthropic.claude-opus-4-6"

    def test_unsupported_provider_still_skipped(self, tmp_path):
        from core.llm.detection import _try_auto_migrate
        old, new = self._make_litellm_config(tmp_path, """
model_list:
  - model_name: vertex
    litellm_params:
      model: vertex_ai/gemini-pro
  - model_name: claude
    litellm_params:
      model: anthropic/claude-opus-4-6
""")
        result = _try_auto_migrate(old, new)
        assert result is True
        models = json.loads(new.read_text())["models"]
        assert {m["provider"] for m in models} == {"anthropic"}

    def test_prints_needs_keys_warning(self, tmp_path, capsys):
        from core.llm.detection import _try_auto_migrate
        old, new = self._make_litellm_config(tmp_path, """
model_list:
  - model_name: claude
    litellm_params:
      model: anthropic/claude-opus-4-6
      api_key: os.environ/ANTHROPIC_API_KEY
""")
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ANTHROPIC_API_KEY", None)
            _try_auto_migrate(old, new)
        captured = capsys.readouterr()
        assert "API keys" in captured.out


class TestGenerateSampleConfig:
    """Test sample config generation."""

    def test_includes_all_default_providers(self):
        from core.llm.detection import _generate_sample_config
        sample = _generate_sample_config()
        for provider in PROVIDER_DEFAULT_MODELS:
            assert f'"provider": "{provider}"' in sample

    def test_uses_default_model_names(self):
        from core.llm.detection import _generate_sample_config
        sample = _generate_sample_config()
        for model in PROVIDER_DEFAULT_MODELS.values():
            assert f'"model": "{model}"' in sample

    def test_no_api_key_in_json_body(self):
        from core.llm.detection import _generate_sample_config
        sample = _generate_sample_config()
        lines = [line for line in sample.splitlines() if not line.strip().startswith("//")]
        data = json.loads("\n".join(lines))
        for model in data["models"]:
            assert "api_key" not in model

    def test_includes_commented_key_example(self):
        from core.llm.detection import _generate_sample_config
        sample = _generate_sample_config()
        assert "// " in sample
        assert "api_key" in sample


class TestCompromisedLitellmDetection:
    """Test litellm compromise detection and hard stop."""

    @patch("core.llm.detection.Path.home")
    def test_182_8_causes_system_exit(self, mock_home, tmp_path):
        mock_home.return_value = tmp_path
        from core.llm.detection import _check_litellm_installed
        with mock_module_attribute(_discovery_imports, 'importlib.metadata', 'version', return_value="1.82.8"):
            with pytest.raises(SystemExit) as exc_info:
                _check_litellm_installed()
            assert "1.82.8" in str(exc_info.value)
            assert "24518" in str(exc_info.value)

    @patch("core.llm.detection.Path.home")
    def test_182_7_causes_system_exit(self, mock_home, tmp_path):
        mock_home.return_value = tmp_path
        from core.llm.detection import _check_litellm_installed
        with mock_module_attribute(_discovery_imports, 'importlib.metadata', 'version', return_value="1.82.7"):
            with pytest.raises(SystemExit) as exc_info:
                _check_litellm_installed()
            assert "1.82.7" in str(exc_info.value)

    @patch("core.llm.detection.Path.home")
    def test_safe_version_no_exit(self, mock_home, tmp_path, capsys):
        mock_home.return_value = tmp_path
        from core.llm.detection import _check_litellm_installed
        with mock_module_attribute(_discovery_imports, 'importlib.metadata', 'version', return_value="1.55.0"):
            _check_litellm_installed()
        captured = capsys.readouterr()
        assert "malicious" not in captured.out

    @patch("core.llm.detection.Path.home")
    def test_182_8_shows_shell_removal(self, mock_home, tmp_path, capsys):
        mock_home.return_value = tmp_path
        from core.llm.detection import _check_litellm_installed
        with mock_module_attribute(_discovery_imports, 'importlib.metadata', 'version', return_value="1.82.8"), \
             pytest.raises(SystemExit):
            _check_litellm_installed()
        captured = capsys.readouterr()
        assert "Do NOT use pip" in captured.out
        # Operator gets a guided two-step removal scoped to actual
        # site-packages locations rather than the previous
        # `find / ...` recommendation (whole-FS scan + path
        # substring match would delete unrelated files).
        assert "site.getsitepackages" in captured.out
        assert "rm -rf" in captured.out
        # Removal scope is the user's site-packages path, not `/`.
        assert "find /" not in captured.out

    @patch("core.llm.detection.Path.home")
    def test_182_7_shows_pip_removal(self, mock_home, tmp_path, capsys):
        mock_home.return_value = tmp_path
        from core.llm.detection import _check_litellm_installed
        with mock_module_attribute(_discovery_imports, 'importlib.metadata', 'version', return_value="1.82.7"), \
             pytest.raises(SystemExit):
            _check_litellm_installed()
        captured = capsys.readouterr()
        assert "pip uninstall litellm" in captured.out


@pytest.mark.skipif(not HAS_PYYAML, reason="PyYAML not installed")
class TestPreemptiveAutoMigration:
    """Test that litellm being installed triggers auto-migration."""

    def test_auto_migrates_when_litellm_installed(self, tmp_path, capsys):
        old_config = tmp_path / ".config" / "litellm" / "config.yaml"
        old_config.parent.mkdir(parents=True)
        old_config.write_text("""
model_list:
  - model_name: claude
    litellm_params:
      model: anthropic/claude-opus-4-6
      api_key: sk-ant-test
""")
        new_config = tmp_path / ".config" / "raptor" / "models.json"

        from core.llm.detection import _check_litellm_installed
        with patch("core.llm.detection.Path.home", return_value=tmp_path), \
             mock_module_attribute(_discovery_imports, 'importlib.metadata', 'version', return_value="1.55.0"):
            _check_litellm_installed()

        assert new_config.exists()
        data = json.loads(new_config.read_text())
        assert data["models"][0]["provider"] == "anthropic"

    def test_no_migration_when_new_config_exists(self, tmp_path):
        old_config = tmp_path / ".config" / "litellm" / "config.yaml"
        old_config.parent.mkdir(parents=True)
        old_config.write_text("model_list: [{model_name: x, litellm_params: {model: openai/gpt-5.2, api_key: k}}]")

        new_config = tmp_path / ".config" / "raptor" / "models.json"
        new_config.parent.mkdir(parents=True)
        new_config.write_text('{"models": []}')

        from core.llm.detection import _check_litellm_installed
        with patch("core.llm.detection.Path.home", return_value=tmp_path), \
             mock_module_attribute(_discovery_imports, 'importlib.metadata', 'version', return_value="1.55.0"):
            _check_litellm_installed()

        assert json.loads(new_config.read_text()) == {"models": []}


class TestConfigHasKeyedModelsSDKGating:
    """Test that _config_has_keyed_models checks SDK availability."""

    def test_returns_false_when_no_sdk(self, tmp_path):
        config = tmp_path / "models.json"
        config.write_text(json.dumps({"models": [
            {"provider": "anthropic", "model": "claude-opus-4-6", "api_key": "sk-ant-test"}
        ]}))
        from core.llm.detection import _config_has_keyed_models
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(config)}), \
             patch("core.llm.detection.ANTHROPIC_SDK_AVAILABLE", False), \
             patch("core.llm.detection.OPENAI_SDK_AVAILABLE", False):
            assert _config_has_keyed_models() is False

    def test_returns_true_when_sdk_available(self, tmp_path):
        config = tmp_path / "models.json"
        config.write_text(json.dumps({"models": [
            {"provider": "anthropic", "model": "claude-opus-4-6", "api_key": "sk-ant-test"}
        ]}))
        from core.llm.detection import _config_has_keyed_models
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(config)}), \
             patch("core.llm.detection.ANTHROPIC_SDK_AVAILABLE", True):
            assert _config_has_keyed_models() is True

    def test_ollama_requires_openai_sdk(self, tmp_path):
        config = tmp_path / "models.json"
        config.write_text(json.dumps({"models": [
            {"provider": "ollama", "model": "llama3", "api_key": "unused"}
        ]}))
        from core.llm.detection import _config_has_keyed_models
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(config)}), \
             patch("core.llm.detection.OPENAI_SDK_AVAILABLE", False), \
             patch("core.llm.detection.ANTHROPIC_SDK_AVAILABLE", False):
            assert _config_has_keyed_models() is False


class TestWarnUnusableKeys:
    """Test warning when API keys are set but SDK is missing."""

    def test_warns_when_key_set_no_sdk(self):
        from core.llm.detection import _warn_unusable_keys
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-ant-test"}), \
             patch("core.llm.detection.ANTHROPIC_SDK_AVAILABLE", False), \
             patch("core.llm.detection.OPENAI_SDK_AVAILABLE", False), \
             patch("core.llm.detection.logger") as mock_logger:
            _warn_unusable_keys()
        mock_logger.warning.assert_called()
        warn_msg = mock_logger.warning.call_args[0][0]
        assert "ANTHROPIC_API_KEY" in warn_msg

    def test_no_warning_when_sdk_available(self):
        from core.llm.detection import _warn_unusable_keys
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-ant-test"}), \
             patch("core.llm.detection.ANTHROPIC_SDK_AVAILABLE", True), \
             patch("core.llm.detection.logger") as mock_logger:
            _warn_unusable_keys()
        mock_logger.warning.assert_not_called()

    def test_no_warning_when_no_key(self):
        from core.llm.detection import _warn_unusable_keys
        with patch.dict(os.environ, {}, clear=False), \
             patch("core.llm.detection.OPENAI_SDK_AVAILABLE", False), \
             patch("core.llm.detection.logger") as mock_logger:
            # Clear every provider key _warn_unusable_keys inspects so the
            # "no key present" precondition holds regardless of a dev's
            # ambient env (patch.dict restores the full environ on exit).
            for _k in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY"):
                os.environ.pop(_k, None)
            _warn_unusable_keys()
        mock_logger.warning.assert_not_called()


class TestFallbackModelsFromConfig:
    """Test that _get_default_fallback_models reads config file."""

    def test_config_fallback_role_used(self, tmp_path):
        """Models with role=fallback in config become fallback models."""
        config = tmp_path / "models.json"
        config.write_text(json.dumps({"models": [
            {"provider": "gemini", "model": "gemini-2.5-pro",
             "api_key": "test-key", "role": "analysis"},
            {"provider": "gemini", "model": "gemini-2.5-flash",
             "api_key": "test-key", "role": "fallback"},
        ]}))
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(config)}, clear=False):
            # Clear env vars so only config is used
            env = {k: v for k, v in os.environ.items()
                   if k not in ("GEMINI_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "MISTRAL_API_KEY")}
            with patch.dict(os.environ, env, clear=True):
                import core.llm.config as cfg
                import core.llm.detection as det
                cfg._thinking_model_checked = False
                cfg._cached_thinking_model = None
                det._cached_llm_availability = None
                fallbacks = _get_default_fallback_models()
        names = [f.model_name for f in fallbacks]
        assert "gemini-2.5-flash" in names
        # Primary should NOT be in fallbacks
        assert "gemini-2.5-pro" not in names

    def test_config_api_key_from_env(self, tmp_path):
        """Config entry without inline api_key resolves from env var."""
        config = tmp_path / "models.json"
        config.write_text(json.dumps({"models": [
            {"provider": "gemini", "model": "gemini-2.5-pro",
             "api_key": "test-key", "role": "analysis"},
            {"provider": "gemini", "model": "gemini-2.5-flash",
             "role": "fallback"},
        ]}))
        with patch.dict(os.environ, {
            "RAPTOR_CONFIG": str(config),
            "GEMINI_API_KEY": "env-key",
        }, clear=False):
            env_clean = {k: v for k, v in os.environ.items()
                         if k not in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "MISTRAL_API_KEY")}
            with patch.dict(os.environ, env_clean, clear=True):
                import core.llm.config as cfg
                import core.llm.detection as det
                cfg._thinking_model_checked = False
                cfg._cached_thinking_model = None
                det._cached_llm_availability = None
                fallbacks = _get_default_fallback_models()
        flash = [f for f in fallbacks if f.model_name == "gemini-2.5-flash"]
        assert len(flash) == 1
        assert flash[0].api_key == "env-key"

    def test_config_timeout_honoured(self, tmp_path):
        """Config file timeout flows through to fallback ModelConfig."""
        entry = {"provider": "gemini", "model": "gemini-2.5-flash",
                 "api_key": "test-key", "timeout": 300}
        mc = _model_config_from_entry(entry)
        assert mc.timeout == 300
        assert mc.model_name == "gemini-2.5-flash"
        assert mc.api_key == "test-key"

    def test_env_var_fallback_when_no_config(self, tmp_path):
        """Without config file, env vars still produce fallbacks (backwards compat)."""
        config = tmp_path / "models.json"
        config.write_text(json.dumps({"models": []}))
        with patch.dict(os.environ, {
            "RAPTOR_CONFIG": str(config),
            "GEMINI_API_KEY": "env-key",
        }, clear=False):
            env_clean = {k: v for k, v in os.environ.items()
                         if k not in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "MISTRAL_API_KEY")}
            with patch.dict(os.environ, env_clean, clear=True):
                import core.llm.config as cfg
                import core.llm.detection as det
                cfg._thinking_model_checked = False
                cfg._cached_thinking_model = None
                det._cached_llm_availability = None
                fallbacks = _get_default_fallback_models()
        names = [f.model_name for f in fallbacks]
        assert "gemini-2.5-flash" in names
        assert "gemini-2.5-pro" not in names


class TestDatedAliasThinkingSelection:
    """Thinking-model selection must match dated configured ids against
    the undated pattern table — a snapshot-pinned Sonnet falling
    through to another (pricier or weaker) entry silently changes what
    the run pays and gets."""

    def _select(self, entries, tmp_path):
        config = tmp_path / "models.json"
        config.write_text(json.dumps(entries))
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(config)}):
            import core.llm.config as cfg
            cfg._thinking_model_checked = False
            cfg._cached_thinking_model = None
            return _get_best_thinking_model()

    def test_dated_id_matches_own_tier(self, tmp_path):
        result = self._select([
            {"provider": "anthropic", "model": "claude-sonnet-4-6-20260115",
             "api_key": "sk-a"},
            {"provider": "gemini", "model": "gemini-2.5-flash",
             "api_key": "sk-g"},
        ], tmp_path)
        assert result is not None
        # Sonnet tier (70) outranks Flash (55); the wire name keeps the
        # operator's dated pin.
        assert result.provider == "anthropic"
        assert result.model_name == "claude-sonnet-4-6-20260115"

    def test_unknown_stripped_id_still_falls_through(self, tmp_path):
        # Two-direction guard: stripping must not invent matches — an
        # id whose undated form is not in the pattern table keeps
        # falling through to the next configured entry.
        result = self._select([
            {"provider": "anthropic", "model": "claude-sonnet-9-9-20990101",
             "api_key": "sk-a"},
            {"provider": "gemini", "model": "gemini-2.5-flash",
             "api_key": "sk-g"},
        ], tmp_path)
        assert result is not None
        assert result.model_name == "gemini-2.5-flash"

    def test_dated_id_resolves_catalog_cost_and_limits(self, tmp_path):
        result = self._select([
            {"provider": "anthropic", "model": "claude-sonnet-4-6-20260115",
             "api_key": "sk-a"},
        ], tmp_path)
        assert result is not None
        limits = MODEL_LIMITS["claude-sonnet-4-6"]
        costs = MODEL_COSTS["claude-sonnet-4-6"]
        assert result.max_tokens == limits["max_output"]
        assert result.max_context == limits["max_context"]
        expected_cost = (costs["input"] + costs["output"]) / 2
        assert result.cost_per_1k_tokens == pytest.approx(expected_cost)

    def test_entry_api_base_wins_cold_start(self, tmp_path):
        # The selection path's own docs promise an explicit api_base in
        # the entry beats the provider endpoint table.
        result = self._select([
            {"provider": "openai", "model": "gpt-5.4", "api_key": "sk-o",
             "api_base": "https://gw.example.test/v1"},
        ], tmp_path)
        assert result is not None
        assert result.api_base == "https://gw.example.test/v1"


class TestClaudecodeEntryCalibration:
    """models.json claudecode entries must get the CLI transport's
    calibrated defaults (600s / flagship-class limits), not the cloud-API
    120s/8192 — the subprocess + --json-schema overhead killed heavy
    structured calls after they had already billed."""

    def test_bare_claudecode_entry_gets_cli_calibration(self, monkeypatch):
        # Sentinel path — pin-model probe disabled so the resolver never
        # reads a host cc-probe cache.
        monkeypatch.setenv("RAPTOR_CC_PIN_MODEL", "0")
        monkeypatch.delenv("RAPTOR_CC_MODEL", raising=False)
        mc = _model_config_from_entry({"provider": "claudecode"})
        assert mc.timeout == 600
        flagship = MODEL_LIMITS.get(PROVIDER_DEFAULT_MODELS["anthropic"], {})
        assert mc.max_tokens == flagship.get("max_output", 32000)
        assert mc.max_context == flagship.get("max_context", 1000000)

    def test_explicit_claudecode_fields_still_win(self, monkeypatch):
        monkeypatch.setenv("RAPTOR_CC_PIN_MODEL", "0")
        monkeypatch.delenv("RAPTOR_CC_MODEL", raising=False)
        mc = _model_config_from_entry({
            "provider": "claudecode", "timeout": 90,
            "max_output": 4096, "max_context": 200000,
        })
        assert mc.timeout == 90
        assert mc.max_tokens == 4096
        assert mc.max_context == 200000

    def test_cloud_entries_keep_generic_defaults(self):
        # Two-direction guard: the CLI calibration must not leak onto
        # cloud-API providers.
        mc = _model_config_from_entry({
            "provider": "gemini", "model": "some-unknown-model",
            "api_key": "k",
        })
        assert mc.timeout == 120
        assert mc.max_tokens == 8192


class TestEntryApiBaseHonoured:
    """An explicit api_base in a models.json entry must reach the
    ModelConfig — otherwise the operator's key is sent to the public
    endpoint instead of their gateway."""

    def test_entry_api_base_wins(self):
        mc = _model_config_from_entry({
            "provider": "openai", "model": "gpt-5.2", "api_key": "k",
            "api_base": "https://gw.example.test/v1",
        })
        assert mc.api_base == "https://gw.example.test/v1"

    def test_default_endpoint_without_entry_api_base(self):
        # Two-direction guard: no entry field -> provider endpoint table.
        from core.llm.model_data import PROVIDER_ENDPOINTS
        mc = _model_config_from_entry({
            "provider": "openai", "model": "gpt-5.2", "api_key": "k",
        })
        assert mc.api_base == PROVIDER_ENDPOINTS["openai"]


class TestFallbackPrimarySkipNormalized:
    """The primary-skip in _get_default_fallback_models must compare the
    NORMALIZED entry identity — the raw entry tuple misses provider
    derivation / model backfill / Bedrock id normalization and re-adds
    the primary as its own fallback."""

    def test_derived_bedrock_primary_not_its_own_fallback(self, monkeypatch):
        import core.llm.config as cfg
        entries = [
            # Provider-less Bedrock-shaped id: normalizes to
            # ("bedrock", "anthropic.claude-opus-4-7") on the mantle
            # surface — the raw tuple ("", "us.anthropic...") never
            # matched the normalized primary key.
            {"model": "us.anthropic.claude-opus-4-7"},
            {"provider": "gemini", "model": "gemini-2.5-flash",
             "api_key": "k", "role": "fallback"},
        ]
        monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "tok")
        monkeypatch.setattr(cfg, "_get_configured_models", lambda: entries)
        monkeypatch.setattr(
            cfg, "_get_default_primary_model",
            lambda: _model_config_from_entry(entries[0]),
        )
        monkeypatch.setattr(cfg, "_get_available_ollama_models", lambda: [])
        monkeypatch.setattr(
            cfg, "detect_llm_availability",
            lambda: type("A", (), {"external_llm": True})(),
        )
        fallbacks = cfg._get_default_fallback_models()
        names = [f.model_name for f in fallbacks]
        assert "anthropic.claude-opus-4-7" not in names
        assert "us.anthropic.claude-opus-4-7" not in names
        # Two-direction guard: the normalized skip must not swallow
        # genuinely distinct entries.
        assert "gemini-2.5-flash" in names


class TestModelDataConsistency:
    """Verify model data tables are internally consistent."""

    def test_all_cost_models_have_limits(self):
        for model in MODEL_COSTS:
            assert model in MODEL_LIMITS, f"'{model}' in MODEL_COSTS but not MODEL_LIMITS"

    def test_all_limit_models_have_costs(self):
        for model in MODEL_LIMITS:
            assert model in MODEL_COSTS, f"'{model}' in MODEL_LIMITS but not MODEL_COSTS"

    def test_all_costs_have_input_and_output(self):
        for model, costs in MODEL_COSTS.items():
            assert "input" in costs, f"'{model}' missing 'input' cost"
            assert "output" in costs, f"'{model}' missing 'output' cost"

    def test_all_limits_have_context_and_output(self):
        for model, limits in MODEL_LIMITS.items():
            assert "max_context" in limits, f"'{model}' missing 'max_context'"
            assert "max_output" in limits, f"'{model}' missing 'max_output'"


class TestOperatorPrimaryOverride:
    """The operator's ``--model`` directive must reach every downstream
    consumer, not just the actor loop. Regression this guards against:
    ``LLMConfig()`` no-arg constructions were silently falling through
    to the models.json-configured "thinking model" (e.g. gemini-2.5-pro),
    inflating per-iteration cost ~20× on tool-loop runs and breaking
    the "if I pass --model, use that model" operator contract.
    """

    def test_override_short_circuits_thinking_model_path(self, tmp_path):
        """When the override is set, ``_get_default_primary_model``
        returns it unconditionally — even when a higher-scored
        thinking model is configured."""
        import core.llm.config as cfg
        from core.llm.config import (
            ModelConfig,
            _get_default_primary_model,
            set_operator_primary_override,
        )

        conf = tmp_path / "models.json"
        conf.write_text(json.dumps({
            "models": [
                {"provider": "gemini", "model": "gemini-2.5-pro",
                 "api_key": "test-key"},
            ]
        }))
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(conf)}, clear=False):
            cfg._thinking_model_checked = False
            cfg._cached_thinking_model = None
            picked = _get_default_primary_model()
            assert picked is not None
            assert picked.provider == "gemini"

            override = ModelConfig(
                provider="anthropic", model_name="claude-opus-4-7",
                api_key="op-key", max_tokens=1000, max_context=200000,
                temperature=0.7, cost_per_1k_tokens=0.015,
            )
            set_operator_primary_override(override)
            picked2 = _get_default_primary_model()
            assert picked2 is override
            assert picked2.provider == "anthropic"
            assert picked2.model_name == "claude-opus-4-7"

    def test_override_beats_prefer_arg(self):
        """``prefer=`` is a downstream consumer's hint. The operator's
        explicit override beats it — otherwise a sub-consumer with a
        specific provider preference could route the run through a
        different model than what the operator asked for."""
        from core.llm.config import (
            ModelConfig,
            _get_default_primary_model,
            set_operator_primary_override,
        )

        override = ModelConfig(
            provider="anthropic", model_name="claude-opus-4-7",
            api_key="op-key", max_tokens=1000, max_context=200000,
            temperature=0.7, cost_per_1k_tokens=0.015,
        )
        set_operator_primary_override(override)
        picked = _get_default_primary_model(prefer=["openai", "gemini"])
        assert picked is override

    def test_llmconfig_no_arg_honours_override(self):
        """The whole reason for the override — every anonymous
        ``LLMConfig()`` construction picks up the operator's choice.
        Without this, sub-consumers deep inside a run (mutator,
        refuter, judge, brain-adjacent LLMs) would silently take the
        thinking-model path."""
        from core.llm.config import (
            LLMConfig,
            ModelConfig,
            set_operator_primary_override,
        )

        override = ModelConfig(
            provider="anthropic", model_name="claude-opus-4-7",
            api_key="op-key", max_tokens=1000, max_context=200000,
            temperature=0.7, cost_per_1k_tokens=0.015,
        )
        set_operator_primary_override(override)
        cfg = LLMConfig()
        assert cfg.primary_model is override

    def test_override_none_restores_default_path(self, tmp_path):
        """Clearing the override with ``None`` restores the pre-fix
        resolution chain — no permanent state change."""
        import core.llm.config as cfg
        from core.llm.config import (
            ModelConfig,
            _get_default_primary_model,
            set_operator_primary_override,
        )

        conf = tmp_path / "models.json"
        conf.write_text(json.dumps({
            "models": [
                {"provider": "gemini", "model": "gemini-2.5-pro",
                 "api_key": "test-key"},
            ]
        }))
        set_operator_primary_override(ModelConfig(
            provider="anthropic", model_name="claude-opus-4-7",
            api_key="op-key", max_tokens=1000, max_context=200000,
            temperature=0.7, cost_per_1k_tokens=0.015,
        ))
        set_operator_primary_override(None)
        with patch.dict(os.environ, {"RAPTOR_CONFIG": str(conf)}, clear=False):
            cfg._thinking_model_checked = False
            cfg._cached_thinking_model = None
            picked = _get_default_primary_model()
            assert picked is not None
            assert picked.provider == "gemini"


class TestCacheDirAnchoredToRaptorDir:
    """``LLMConfig.cache_dir`` must resolve against the RAPTOR install,
    not the process cwd — a bare-shell invocation from a scanned repo
    otherwise dropped ``out/llm_cache/`` into the target tree and
    missed the real cache on every call."""

    def test_anchored_under_raptor_dir_not_cwd(self, monkeypatch, tmp_path):
        from core.llm.config import _default_cache_dir
        raptor_dir = tmp_path / "raptor-install"
        scanned_repo = tmp_path / "scanned-repo"
        raptor_dir.mkdir()
        scanned_repo.mkdir()
        monkeypatch.setenv("RAPTOR_DIR", str(raptor_dir))
        monkeypatch.chdir(scanned_repo)
        resolved = _default_cache_dir().resolve()
        assert resolved == (raptor_dir / "out" / "llm_cache").resolve()
        assert not str(resolved).startswith(str(scanned_repo.resolve()))

    def test_unset_raptor_dir_raises_keyerror(self, monkeypatch):
        """Other direction: unset RAPTOR_DIR is a configuration error
        (KeyError), never a cwd-relative guess — a relative default
        would drop the cache next to whatever directory the process
        started in."""
        from core.llm.config import _default_cache_dir
        monkeypatch.delenv("RAPTOR_DIR", raising=False)
        with pytest.raises(KeyError):
            _default_cache_dir()

    def test_llmconfig_default_uses_factory(self, monkeypatch, tmp_path):
        from core.llm.config import LLMConfig
        raptor_dir = tmp_path / "raptor-install"
        raptor_dir.mkdir()
        monkeypatch.setenv("RAPTOR_DIR", str(raptor_dir))
        cfg = LLMConfig(primary_model=None)
        assert cfg.cache_dir == raptor_dir / "out" / "llm_cache"
