"""An old LiteLLM config stops LLM selection; only the operator converts it."""

from __future__ import annotations

import errno
import importlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from core.llm import config, detection, litellm_migration as migration, model_resolution
from core.testing.module_registry import mock_module_registry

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
    # Reading a converted entry looks its model name up at the provider.
    monkeypatch.setattr(model_resolution, "_fetch_inventory", lambda _key: [])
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


def test_sca_goes_on_without_a_model_and_says_why(home, caplog):
    from packages.sca.llm import get_llm_client
    with caplog.at_level("DEBUG"):
        assert get_llm_client() is None
    (record,) = [item for item in caplog.records if item.name == "packages.sca.llm"]
    assert record.levelname == "WARNING" and not record.exc_info
    assert migration.COMMAND in record.getMessage()


@pytest.mark.parametrize("key", [None, "ANTHROPIC_API_KEY"])
@pytest.mark.parametrize("package, module, function", [
    ("cve_diff", "cve_diff.llm.auth", "resolve_auth"),
    ("cve_env", "cve_env.agent.core_loop", "_resolve_provider"),
])
def test_commands_with_their_own_provider_choice_stop_too(
        home, monkeypatch, key, package, module, function):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.syspath_prepend(str(root / "packages" / package))
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    if key:
        monkeypatch.setenv(key, _KEY)
    choose = getattr(importlib.import_module(module), function)
    with pytest.raises(migration.ModelsConfigMigrationRequired):
        choose("claude-opus-4-7")


def test_openant_does_not_take_a_key_from_the_environment(home, monkeypatch, tmp_path):
    from packages.openant import scanner
    monkeypatch.setenv("ANTHROPIC_API_KEY", _KEY)
    monkeypatch.setattr(scanner, "_spawn_and_collect", lambda *_: pytest.fail("started"))
    settings = scanner.OpenAntConfig(core_path=tmp_path, direct_credential_consent=True)
    with pytest.raises(migration.ModelsConfigMigrationRequired):
        scanner.run_openant_scan(tmp_path, tmp_path / "out", settings)


def test_claude_code_is_not_used_instead(home, monkeypatch, tmp_path):
    from core.build.build_detector import BuildDetector
    from core.llm.cc_adapter import resolve_claude_cli
    with pytest.raises(migration.ModelsConfigMigrationRequired):
        resolve_claude_cli("/bin/true")
    monkeypatch.setattr("shutil.which", lambda _name: pytest.fail("looked for claude"))
    assert BuildDetector(tmp_path)._cc_suggest_flags([{"file": "a", "error": "b"}], "cpp") is None


def test_health_check_sends_no_key(home, monkeypatch):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.syspath_prepend(str(root / "packages/cve_diff"))
    monkeypatch.setenv("ANTHROPIC_API_KEY", _KEY)
    health = importlib.import_module("cve_diff.infra.service_health")
    monkeypatch.setattr(health, "_client", lambda: pytest.fail("request sent"))
    result = health.probe_anthropic()
    assert not result.ok and migration.COMMAND in result.detail


def test_developers_own_old_config_does_not_stop_tests(home):
    # The outer file is the developer's; the named test plants its own.
    tests = ("core/llm/tests/test_budget_terminal.py",
             "core/llm/tests/test_litellm_migration.py::"
             "test_commands_with_their_own_provider_choice_stop_too")
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-n0", "-p", "no:cacheprovider", *tests],
        cwd=_ROOT, env={**os.environ, "HOME": str(home), "RAPTOR_CONFIG": str(home / "absent.json")},
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stdout[-3000:]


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
    message = migration.migration_required()
    # Nobody knows that the file exists, so the message must not say it.
    assert "cannot check" in message and "exists" not in message
    assert str(_old(home)) in message
    _new(home).parent.mkdir()
    _new(home).write_text("{}")
    assert migration.migration_required() is None


# Conversion --------------------------------------------------------------

def _convert(*entries):
    return migration.convert(json.dumps({"model_list": [
        {"litellm_params": entry} for entry in entries]}).encode())


def test_convert_keeps_provider_model_key_and_endpoint():
    models, notes = _convert(
        {"model": "openai/gpt-5.2", "api_key": _KEY, "api_base": "https://gw.example/v1/"},
        {"model": "bedrock/anthropic.claude-opus-4-6"},
        {"model": "ollama/llama3", "api_base": "http://localhost:11434"},
    )
    assert models == [
        {"provider": "openai", "model": "gpt-5.2", "api_base": "https://gw.example/v1",
         "api_key": _KEY},
        {"provider": "bedrock", "model": "anthropic.claude-opus-4-6"},
        {"provider": "ollama", "model": "llama3", "api_base": "http://localhost:11434/v1"},
    ]
    assert notes == []


@pytest.mark.parametrize("entry, kept", [
    ({"model": f"vertex_ai/{_KEY}"}, False),
    ({"model": _KEY}, False),
    ({"api_key": _KEY}, False),
    ({"model": "openai/m", "api_key": _KEY, "api_base": f"os.environ/{_KEY}"}, False),
    ({"model": "openai/m", "api_key": f"os.environ/{_KEY}"}, True),
    ({"model": "openai/m", "api_key": [_KEY]}, True),
    ({"model": "openai/m", "api_key": _KEY, "custom_llm_provider": "azure",
      "api_version": _KEY}, False),
    ({"model": "openai/m", "api_key": _KEY, "extra_headers": {"x": _KEY}}, False),
    ({"model": "bedrock/m", "aws_bedrock_runtime_endpoint": _KEY}, False),
    ({"model": "openai/m", "api_key": _KEY, "a_new_setting": _KEY}, False),
    ({"model": "openai/m", "api_key": _KEY, "api_base": "https://a.example",
      "base_url": f"https://{_KEY}"}, False),
    ({"model": "openai/m", "api_key": _KEY, _KEY: 1}, False),
])
def test_notes_never_quote_the_old_config(entry, kept):
    good = {"model": "anthropic/claude-opus-4-6"}
    models, notes = _convert(good, entry)
    assert len(models) == (2 if kept else 1)
    assert len(notes) == 1 and "Entry 2" in notes[0] and _KEY not in notes[0]
    assert not any("api_key" in model for model in models)


@pytest.mark.parametrize("section", [
    {"litellm_settings": {"api_base": f"https://{_KEY}"}},
    {"router_settings": {"default_litellm_params": {"timeout": 3}}},
    {"environment_variables": {"OPENAI_API_BASE": _KEY}},
    {"environment_variables": {"ANTHROPIC_BASE_URL": _KEY}},
    {"general_settings": [{"deeper": {"custom_llm_provider": "azure"}}]},
])
def test_an_endpoint_elsewhere_applies_to_entries_without_their_own(section):
    entries = [
        {"litellm_params": {"model": "openai/a", "api_key": _KEY}},
        {"litellm_params": {"model": "openai/b", "api_base": "https://b.example"}}]
    models, notes = migration.convert(json.dumps({"model_list": entries, **section}).encode())
    assert [model["model"] for model in models] == ["b"]
    assert len(notes) == 2 and "Entry 1" in notes[0] and next(iter(section)) in notes[1]
    assert _KEY not in "".join(notes)


def test_an_endpoint_beside_the_parameters_leaves_the_entry_out():
    entry = {"model_name": "x", "api_base": "https://a.example",
             "litellm_params": {"model": "openai/a", "api_key": _KEY}}
    with pytest.raises(migration.OldConfigUnusable):
        migration.convert(json.dumps({"model_list": [entry]}).encode())


def test_harmless_settings_do_not_stop_an_entry():
    models, notes = migration.convert(b"""
model_list:
  - model_name: one
    model_info: {id: one, base_model: gpt-5.2}
    litellm_params: {model: openai/a, rpm: 5, temperature: 0, api_base: null, api_version: null}
litellm_settings: &loop {drop_params: true, callbacks: [langfuse], again: *loop}
general_settings: {master_key: dummy, database_url: dummy}
environment_variables: {LANGFUSE_HOST: dummy}
""")
    assert models == [{"provider": "openai", "model": "a"}]
    assert notes[0] == "Entry 1: not copied: rpm, temperature, model_info."
    assert len(notes) == 2
    assert "litellm_settings, general_settings, environment_variables." in notes[1]


def test_what_is_not_converted_is_named_without_text_from_the_file():
    models, notes = migration.convert(json.dumps({
        "model_list": [{"litellm_params": {"model": "openai/a", "timeout": 5}, _KEY: _KEY}],
        "environment_variables": {_KEY: _KEY}, _KEY: _KEY, "router_settings": {},
    }).encode())
    assert models == [{"provider": "openai", "model": "a"}]
    assert notes[0] == "Entry 1: not copied: timeout, settings outside litellm_params."
    assert "environment_variables, sections that RAPTOR does not know." in notes[1]
    assert "router_settings" not in notes[1]  # It is empty.
    assert len(notes) == 2 and _KEY not in "".join(notes)


def test_wildcard_entry_is_left_out():
    models, notes = _convert({"model": "openai/*", "api_key": _KEY}, {"model": "openai/a"})
    assert [model["model"] for model in models] == ["a"] and "Entry 1" in notes[0]


def test_reasons_are_shown_when_no_entry_is_usable():
    with pytest.raises(migration.OldConfigUnusable) as caught:
        migration.convert(json.dumps({
            "model_list": [{"litellm_params": {"model": f"azure/{_KEY}"}}] * 60,
            "include": [_KEY]}).encode())
    message = str(caught.value)
    assert "Nothing was written" in message and "Entry 1 was left out" in message
    assert "Entry 50 " in message and "Entry 51 " not in message and "10 more notes" in message
    assert "Not copied: include." in message and _KEY not in message


@pytest.mark.parametrize("provider", ["openai", "mistral", "ollama"])
def test_a_converted_endpoint_is_the_one_the_client_uses(provider):
    pytest.importorskip("openai")
    from core.llm.config import _model_config_from_entry
    from core.llm.providers import create_provider
    models, _ = _convert({"model": f"{provider}/m", "api_key": _KEY,
                          "api_base": "https://gateway.example/v1"})
    client = create_provider(_model_config_from_entry(models[0])).client  # Sends nothing.
    assert str(client.base_url).rstrip("/") == "https://gateway.example/v1"


@pytest.mark.parametrize("provider", ["anthropic", "gemini", "bedrock", "claudecode"])
def test_an_endpoint_that_raptor_would_ignore_leaves_the_entry_out(provider):
    with pytest.raises(migration.OldConfigUnusable, match="Entry 1") as caught:
        _convert({"model": f"{provider}/m", "api_key": _KEY, "api_base": f"https://{_KEY}"})
    assert _KEY not in str(caught.value)


@pytest.mark.parametrize("provider, api_base", [
    ("anthropic", "https://api.anthropic.com"),
    ("gemini", "https://generativelanguage.googleapis.com/v1beta"),
    ("bedrock", "https://bedrock-runtime.eu-west-1.amazonaws.com"),
])
def test_the_providers_own_address_is_no_other_endpoint(provider, api_base):
    models, notes = _convert({"model": f"{provider}/m", "api_key": _KEY, "api_base": api_base})
    assert models == [{"provider": provider, "model": "m", "api_key": _KEY}]
    assert ["region" in note for note in notes] == [True] * (provider == "bedrock")


def test_an_included_file_can_set_an_endpoint():
    with pytest.raises(migration.OldConfigUnusable, match="Entry 1"):
        migration.convert(f"include: [other.yaml]\n{_YAML}".encode())


@pytest.mark.parametrize("tag", ["bool", "timestamp", "int", "float"])
def test_a_wrongly_tagged_value_is_not_quoted(tag):
    text = f"{_YAML}\nx: !!{tag} {'' if tag == 'int' else _KEY}\n"
    with pytest.raises(migration.OldConfigUnusable) as caught:
        migration.convert(text.encode())
    assert _KEY not in str(caught.value) and caught.value.__suppress_context__


def _merges():
    lines = ["a0: &a0 {k: 1}"]
    lines += [f"a{n}: &a{n} {{<<: [{', '.join([f'*a{n - 1}'] * 10)}]}}" for n in range(1, 7)]
    return "\n".join(lines) + _YAML  # A million settings, and a usable entry.


@pytest.mark.parametrize("text", [
    pytest.param("[" * 100_000, id="deep-flow"),
    pytest.param("- " * 5_000 + "x", id="deep-block"),
    pytest.param(_merges(), id="merges"),
    pytest.param(f"? 0x{'f' * 5_000}\n: 1", id="huge-number-as-name"),
    pytest.param(f"model_list:\n- litellm_params: &p {{model: openai/{'m' * 9_000}}}\n"
                 + "- litellm_params: *p\n" * 200, id="repeated-by-aliases"),
    pytest.param("model_list: [{litellm_params: {model: openai/m, "
                 "api_base: &a [*a], base_url: &b [*b]}}]", id="contains-itself"),
])
def test_huge_or_deep_old_config_is_refused(home, text):
    _new(home).parent.mkdir(mode=0o700)
    _old(home).write_text(f"# {_KEY}\n{text}\n")
    _refused(home, "old config|converted config")


def test_text_that_cannot_be_stored_is_refused(home):
    _old(home).write_text(_YAML.replace(_KEY, '"\\uD800"'))
    with pytest.raises(migration.MigrationRefused, match="cannot be stored"):
        migration.migrate()
    assert not _new(home).exists()


def test_mode_of_the_old_file_comes_with_a_hint(home):
    _old(home).chmod(0o660)
    with pytest.raises(migration.MigrationRefused) as caught:
        migration.migrate()
    assert f"Run: chmod 600 {_old(home)}" in str(caught.value)


@pytest.mark.parametrize("mode, warned", [(0o644, True), (0o640, True), (0o600, False)])
def test_old_file_that_others_can_read_gives_a_warning(home, mode, warned):
    _old(home).chmod(mode)
    path, count, notes = migration.migrate()
    assert path.exists() and count == 1 and len(notes) == warned
    assert all(f"Run: chmod 600 {_old(home)}" in note for note in notes)
    assert stat.S_IMODE(_old(home).stat().st_mode) == mode  # Only the owner changes it.


def test_unusable_old_file_that_others_can_read_gives_the_warning_too(home):
    _old(home).write_text("model_list: []\n")
    _old(home).chmod(0o644)
    with pytest.raises(migration.OldConfigUnusable, match="chmod 600"):
        migration.migrate()


def test_file_of_another_user_is_refused(home, monkeypatch):
    real = os.fstat
    inode = _old(home).stat().st_ino

    def foreign(descriptor):
        info = real(descriptor)
        if info.st_ino != inode:
            return info
        values = list(info)
        values[4] += 1
        return os.stat_result(values)

    monkeypatch.setattr(migration.os, "fstat", foreign)
    with pytest.raises(migration.MigrationRefused, match="belongs to you") as caught:
        migration.migrate()
    assert "chmod" not in str(caught.value)  # It would not help.
    assert not _new(home).exists()


def test_usual_environment_variable_needs_no_key_or_note(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    models, notes = _convert(
        {"model": "anthropic/m", "api_key": "os.environ/ANTHROPIC_API_KEY"})
    assert models == [{"provider": "anthropic", "model": "m"}] and notes == []


@pytest.mark.parametrize("text", [
    f"{_KEY}: [", f"api_key: '{_KEY}", "", "[]", "model_list: 3", "model_list: []",
    "model_list: [1, null, {litellm_params: 4}]", b"\xff\xfe\x00",
])
def test_unusable_old_config_is_refused_without_quoting_it(text):
    data = text if isinstance(text, bytes) else text.encode()
    with pytest.raises(migration.OldConfigUnusable) as caught:
        migration.convert(data)
    assert _KEY not in str(caught.value)
    # A traceback must not show the parser error, which quotes the file.
    assert caught.value.__suppress_context__ or caught.value.__context__ is None


def test_missing_yaml_parser_is_refused(home):
    with mock_module_registry({"yaml": None}):
        with pytest.raises(migration.OldConfigUnusable, match="PyYAML"):
            migration.migrate()
    assert not _new(home).exists()


# Publication -------------------------------------------------------------

@pytest.mark.fresh_process  # It reads a config, which an earlier launch would prevent.
@pytest.mark.parametrize("unnamed", [True, False])
def test_migrate_creates_a_private_complete_file(home, monkeypatch, unnamed):
    if not unnamed:
        monkeypatch.delattr(migration.os, "O_TMPFILE", raising=False)
    before = _old(home).stat()
    path, count, notes = migration.migrate()
    assert (path, count, notes) == (_new(home), 1, [])
    info = path.stat()
    assert stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert json.loads(path.read_text()) == {"models": [
        {"provider": "anthropic", "model": "claude-opus-4-6", "api_key": _KEY}]}
    assert os.listdir(path.parent) == ["models.json"]
    assert _old(home).stat().st_mtime_ns == before.st_mtime_ns
    assert detection._read_config_models()[0]["api_key"] == _KEY


def test_migrate_follows_the_config_override(home, monkeypatch, tmp_path):
    folder = tmp_path / "elsewhere"
    folder.mkdir(mode=0o700)
    monkeypatch.chdir(folder)
    monkeypatch.setenv("RAPTOR_CONFIG", "mine.json")
    assert migration.migrate()[0] == folder / "mine.json"
    assert not _new(home).parent.exists()


def _refused(home, match):
    before = {path: path.lstat() for path in home.parent.rglob("*")}
    with pytest.raises(migration.MigrationRefused, match=match) as caught:
        migration.migrate()
    assert _KEY not in str(caught.value)
    after = {path: path.lstat() for path in home.parent.rglob("*")}
    assert set(after) == set(before)
    assert all(after[p].st_ino == before[p].st_ino
               and after[p].st_mtime_ns == before[p].st_mtime_ns for p in before)


@pytest.mark.parametrize("kind", ["valid", "malformed", "empty", "directory",
                                  "link", "dangling", "fifo"])
def test_existing_destination_is_never_touched(home, kind):
    new = _new(home)
    new.parent.mkdir(mode=0o700)
    if kind == "directory":
        new.mkdir()
    elif kind == "fifo":
        os.mkfifo(new)
    elif kind in ("link", "dangling"):
        target = home / "elsewhere.json"
        if kind == "link":
            target.write_text("[]")
        new.symlink_to(target)
    else:
        new.write_text({"valid": "[]", "malformed": "{", "empty": ""}[kind])
    _refused(home, "already exists")


@pytest.mark.parametrize("mode", [0o755, 0o770, 0o701])
def test_destination_folder_must_be_private(home, mode):
    _new(home).parent.mkdir()
    _new(home).parent.chmod(mode)
    _refused(home, "chmod 700")


@pytest.mark.parametrize("folder", [".config/raptor", ".config"])
def test_linked_folder_is_refused(home, folder):
    real = home / "real"
    if folder == ".config":
        (home / ".config").rename(real)
    else:
        real.mkdir(mode=0o700)
    (home / folder).symlink_to(real)
    _refused(home, "is a link")


def test_folder_that_others_can_change_is_refused(home):
    home.chmod(0o777)
    _refused(home, "can be changed by other users")


def test_folder_of_another_user_is_not_trusted(tmp_path):
    values = list(os.stat(tmp_path))
    assert migration._trusted_directory(os.stat_result(values))
    values[4] = os.geteuid() + 1
    assert not migration._trusted_directory(os.stat_result(values))


@pytest.mark.parametrize("value, match", [
    ("~/models.json", "starts with ~"),
    ("{tmp}/absent/models.json", "does not exist"),
])
def test_uncertain_override_is_refused(home, monkeypatch, tmp_path, value, match):
    monkeypatch.setenv("RAPTOR_CONFIG", value.format(tmp=tmp_path))
    _refused(home, match)


def test_override_through_a_link_and_parent_step_is_refused(home, monkeypatch, tmp_path):
    # The text of this path and the file it opens are in different folders.
    inner = tmp_path / "a/b"
    inner.mkdir(parents=True, mode=0o700)
    (tmp_path / "a").chmod(0o700)
    (tmp_path / "jump").symlink_to(inner)
    monkeypatch.setenv("RAPTOR_CONFIG", str(tmp_path / "jump/../models.json"))
    _refused(home, "does not lead to the file")


@pytest.mark.parametrize("kind, match", [
    ("missing", "no old LiteLLM config"), ("link", "failed"), ("fifo", "regular file"),
    ("loose", "only you can change"), ("large", "too large")])
def test_old_file_must_be_certain(home, kind, match):
    old = _old(home)
    _new(home).parent.mkdir(mode=0o700)
    if kind == "loose":
        old.chmod(0o666)
    elif kind == "large":
        old.write_text("#" * (migration._MAX_OLD_CONFIG_BYTES + 1))
    else:
        old.rename(home / "moved")
        if kind == "link":
            old.symlink_to(home / "moved")
        elif kind == "fifo":
            os.mkfifo(old)
    _refused(home, match)


# Interruption ------------------------------------------------------------

@pytest.mark.parametrize("unnamed", [True, False])
@pytest.mark.parametrize("racer", ["file", "link"])
def test_file_that_appears_meanwhile_is_kept(home, monkeypatch, unnamed, racer):
    if not unnamed:
        monkeypatch.delattr(migration.os, "O_TMPFILE", raising=False)
    real = migration._write_all

    def race(descriptor, data):
        real(descriptor, data)
        if racer == "file":
            _new(home).write_text("theirs")
        else:
            _new(home).symlink_to(home / "target")

    monkeypatch.setattr(migration, "_write_all", race)
    with pytest.raises(migration.MigrationRefused, match="appeared"):
        migration.migrate()
    assert os.listdir(_new(home).parent) == ["models.json"]
    if racer == "file":
        assert _new(home).read_text() == "theirs"
    assert not (home / "target").exists()


@pytest.mark.skipif(sys.platform != "linux", reason="unnamed files are a Linux feature")
@pytest.mark.parametrize("unnamed", [True, False])
@pytest.mark.parametrize("point", ["before-write", "after-write"])
def test_killed_process_never_leaves_a_partial_config(home, monkeypatch, unnamed, point):
    if not unnamed:
        monkeypatch.delattr(migration.os, "O_TMPFILE", raising=False)
    real = migration._write_all

    def die(descriptor, data):
        if point == "after-write":
            real(descriptor, data)
        os._exit(9)

    monkeypatch.setattr(migration, "_write_all", die)
    child = os.fork()
    if child == 0:
        try:
            migration.migrate()
        finally:
            os._exit(1)
    assert os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 9
    left = os.listdir(_new(home).parent)
    monkeypatch.setattr(migration, "_write_all", real)
    if unnamed:
        assert left == []
        migration.migrate()
        assert _new(home).exists()
    else:
        assert left == [migration._TEMPORARY_NAME]
        _refused(home, "left from an interrupted migration")


# Command -----------------------------------------------------------------

_ROOT = Path(__file__).resolve().parents[3]


def _command(home, *arguments, terminal):
    import pty
    environment = {"HOME": str(home), "PATH": os.environ["PATH"],
                   "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(home.parent)}
    command = [str(_ROOT / "bin/raptor"), "migrate-config", *arguments]
    if not terminal:
        done = subprocess.run(command, env=environment, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=60, check=False)
        return done.returncode, done.stdout + done.stderr
    master, slave = pty.openpty()
    with subprocess.Popen(command, env=environment, stdin=slave, stdout=slave,
                          stderr=slave, start_new_session=True) as process:
        os.close(slave)
        output = b""
        while True:
            try:
                chunk = os.read(master, 4096)
            except OSError:  # The terminal closes when the command ends.
                break
            if not chunk:
                break
            output += chunk
        os.close(master)
        code = process.wait(timeout=60)
    return code, output.decode()


@pytest.mark.skipif(sys.platform == "win32", reason="needs a terminal device")
def test_command_needs_a_terminal_and_prints_no_key(home):
    code, output = _command(home, terminal=False)
    assert code == 2 and "own terminal" in output and not _new(home).exists()

    code, output = _command(home, _KEY, terminal=True)
    assert code == 2 and _KEY not in output and not _new(home).exists()

    code, output = _command(home, terminal=True)
    assert code == 0, output
    assert "Wrote 1 model(s)" in output and _KEY not in output
    assert json.loads(_new(home).read_text())["models"][0]["api_key"] == _KEY

    code, output = _command(home, terminal=True)
    assert code == 1 and "already exists" in output and _KEY not in output


def test_command_is_not_pre_approved():
    settings = (_ROOT / ".claude/settings.json").read_text()
    assert "migrate-config" not in settings
    for rule in json.loads(settings)["permissions"]["allow"]:
        assert rule not in ("Bash", "Bash(*)", "Bash(libexec/*)", "Bash(bin/raptor *)")
