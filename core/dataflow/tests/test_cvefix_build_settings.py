"""The fetched project's build keeps its caches inside the work area."""

from types import SimpleNamespace

import pytest

import core.sandbox
from core.dataflow import cvefix_walk
from core.testing.bound_settings import split_settings


_LANGUAGES = pytest.mark.parametrize("lang, names", [
    ("java", {"MAVEN_OPTS"}),
    ("go", {"GOMODCACHE", "GOPATH", "GOCACHE", "GOFLAGS"}),
])


@_LANGUAGES
def test_linked_codeql_is_started_by_its_real_path(tmp_path, monkeypatch, lang, names):
    """A link on the way to it may lie outside the sandbox's view."""
    real = tmp_path / "install" / "codeql"
    real.parent.mkdir()
    real.write_text("")
    link = tmp_path / "codeql"
    link.symlink_to(real)
    launched = []
    monkeypatch.setattr(core.sandbox, "check_landlock_available", lambda: True)
    monkeypatch.setattr(core.sandbox, "run_untrusted_networked", lambda command, **_: (
        launched.append(split_settings(command)) or SimpleNamespace(returncode=0)))
    assert cvefix_walk._run_autobuild_sandboxed(
        [str(link), "x"], work_root=tmp_path, codeql_bin=str(link), timeout=5, lang=lang)
    (settings, command), = launched
    assert settings.keys() == names and command == [str(real.resolve()), "x"]


@_LANGUAGES
def test_cache_settings_stand_in_the_command(tmp_path, monkeypatch, lang, names):
    """Beside a models config the sandbox drops these names from env=."""
    launched = []

    def record(command, **options):
        launched.append((split_settings(command), options["env"]))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(core.sandbox, "check_landlock_available", lambda: True)
    monkeypatch.setattr(core.sandbox, "run_untrusted_networked", record)
    assert cvefix_walk._run_autobuild_sandboxed(
        ["owned-codeql", "x"], work_root=tmp_path, codeql_bin="codeql", timeout=5, lang=lang)
    ((settings, command), environment), = launched
    assert settings.keys() == names and settings.items() <= environment.items()
    assert command == ["owned-codeql", "x"]
