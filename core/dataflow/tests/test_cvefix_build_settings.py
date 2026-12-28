"""The fetched project's build keeps its caches inside the work area."""

from types import SimpleNamespace

import pytest

import core.sandbox
from core.dataflow import cvefix_walk
from core.testing.bound_settings import split_settings


@pytest.mark.parametrize("lang, names", [
    ("java", {"MAVEN_OPTS"}),
    ("go", {"GOMODCACHE", "GOPATH", "GOCACHE", "GOFLAGS"}),
])
def test_cache_settings_stand_in_the_command(tmp_path, monkeypatch, lang, names):
    """Beside a models config the sandbox drops these names from env=."""
    launched = []

    def record(command, **options):
        launched.append((split_settings(command), options["env"]))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(core.sandbox, "check_landlock_available", lambda: True)
    monkeypatch.setattr(core.sandbox, "run_untrusted_networked", record)
    assert cvefix_walk._run_autobuild_sandboxed(
        ["codeql", "x"], work_root=tmp_path, codeql_bin="codeql", timeout=5, lang=lang)
    ((settings, command), environment), = launched
    assert settings.keys() == names and settings.items() <= environment.items()
    assert command == ["codeql", "x"]
