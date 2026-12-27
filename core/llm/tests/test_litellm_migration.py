"""An old LiteLLM config stops LLM selection; only the operator converts it."""

from __future__ import annotations

import errno
import os

import pytest

from core.llm import config, detection, litellm_migration as migration

_KEY = "dummy-secret-value"
_YAML = f"""
model_list:
  - model_name: one
    litellm_params: {{model: anthropic/claude-opus-4-6, api_key: {_KEY}}}
"""


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    old = home / ".config/litellm/config.yaml"
    old.parent.mkdir(parents=True)
    old.write_text(_YAML)
    for folder in (tmp_path, home, home / ".config", old.parent):
        folder.chmod(0o700)
    old.chmod(0o600)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("RAPTOR_CONFIG", raising=False)
    monkeypatch.setattr(detection, "_cached_llm_availability", None)
    return home


def _old(home):
    return home / ".config/litellm/config.yaml"


def _new(home):
    return home / ".config/raptor/models.json"


def _files(root):
    return sorted(str(path.relative_to(root)) for path in root.rglob("*"))


# Detection ---------------------------------------------------------------

@pytest.mark.parametrize("source", ["none", "ANTHROPIC_API_KEY", "RAPTOR_LLM_SOCKET"])
@pytest.mark.parametrize("select", [
    detection.detect_llm_availability,
    detection._read_config_models,
    config._get_default_primary_model,
    lambda: config._get_default_primary_model(prefer=["anthropic"]),
    config._get_default_fallback_models,
    config.LLMConfig,
], ids=["detect", "read-config", "primary", "preferred", "fallbacks", "LLMConfig"])
def test_pending_migration_selects_nothing_and_writes_nothing(
        home, monkeypatch, source, select):
    if source != "none":
        monkeypatch.setenv(source, "dummy")
    monkeypatch.setattr(detection, "_get_available_ollama_models", lambda: ["llama3"])
    before = _files(home)
    for _ in range(2):  # The refusal is not cached away.
        with pytest.raises(migration.ModelsConfigMigrationRequired) as caught:
            select()
    message = str(caught.value)
    assert "Migration required" in message and "raptor migrate-config" in message
    assert _KEY not in message
    assert _files(home) == before


def test_unhandled_refusal_ends_a_command_without_traceback(home):
    error = migration.ModelsConfigMigrationRequired("text")
    assert isinstance(error, SystemExit) and error.code == "text"
    assert isinstance(error, Exception)  # Optional features stay without an LLM.


def test_soft_client_factory_gives_no_client(home, monkeypatch):
    from core.llm.factory import get_client
    monkeypatch.setenv("ANTHROPIC_API_KEY", "dummy")
    assert get_client() is None


def test_startup_reports_the_pending_migration(home, monkeypatch):
    from core.startup import init
    monkeypatch.setattr(init, "_resolve_primary_transport",
                        lambda: pytest.fail("another source was considered"))
    lines, warnings = init.check_llm()
    assert "migrated" in lines[0]
    assert "raptor migrate-config" in warnings[0]


@pytest.mark.parametrize("state", ["no-old-file", "default-exists", "override-exists"])
def test_nothing_is_pending(home, monkeypatch, tmp_path, state):
    if state == "no-old-file":
        _old(home).unlink()
    elif state == "default-exists":
        _new(home).parent.mkdir()
        _new(home).write_text("{ malformed")
    else:
        override = tmp_path / "other.json"
        override.write_text("[]")
        monkeypatch.setenv("RAPTOR_CONFIG", str(override))
    assert migration.migration_required() is None


def test_missing_override_is_pending_even_with_a_default_file(home, monkeypatch, tmp_path):
    _new(home).parent.mkdir()
    _new(home).write_text("[]")
    monkeypatch.setenv("RAPTOR_CONFIG", str(tmp_path / "absent.json"))
    assert str(tmp_path / "absent.json") in migration.migration_required()


def test_unreadable_old_location_counts_as_present(home, monkeypatch):
    real = os.stat

    def denied(path, *args, **kwargs):
        if path == _old(home):
            raise PermissionError(errno.EACCES, "denied")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(migration.os, "stat", denied)
    assert migration.migration_required()
