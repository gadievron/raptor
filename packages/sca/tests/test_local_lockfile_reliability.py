"""Preserve valid local resolver outputs across partial reads and writes."""

import pytest

from core import atomic_fs
from core.json import JsonCache
from core.testing.module_bindings import patch_module_attribute
from packages.sca import resolvers, update
from packages.sca.resolvers import ResolverResult, _cache


class LocalResolver:
    ecosystem = "npm"
    MANIFEST_FILES = ("package.json",)

    def is_available(self):
        return True

    def dry_run(self, project_dir, *, timeout=120):
        return ResolverResult("npm", True, True, b"fresh", unresolved=("workspace",))


@pytest.mark.parametrize("damage", [
    {"proposed_lockfile_b64": "!!!"},
    {"proposed_lockfile_b64": 1},
    {"unresolved": False},
    {"success": False},
    {"ecosystem": "Go"},
])
def test_refresh_only_damaged_record(tmp_path, monkeypatch, damage, caplog):
    monkeypatch.setattr(_cache, "_OVERRIDE_CONFIG_PATH", tmp_path / "policy.json")
    cache = JsonCache(root=tmp_path / "cache")
    resolver = LocalResolver()
    projects = [tmp_path / "a", tmp_path / "b"]
    for project in projects:
        project.mkdir()
        (project / "package.json").write_text('{"name":"' + project.name + '"}')
        key = _cache._cache_key(resolver, _cache.manifest_hash(resolver, project))
        data = _cache._serialise(ResolverResult("npm", True, True, b"cached"))
        if project == projects[1]:
            data.update(damage)
        cache.put(key, data, ttl_seconds=3600)

    good, refreshed = _cache.cached_dry_run_batch(resolver, projects, cache=cache)
    assert good.proposed_lockfile == b"cached"
    assert refreshed == resolver.dry_run(projects[1])
    assert "invalid cached result" in caplog.text
    assert _cache.cached_dry_run(resolver, projects[1], cache=cache) == refreshed


def test_cascade_keeps_previous_lockfile_on_write_error(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(resolvers, "get_resolver", lambda *a, **kw: LocalResolver())
    lockfile = tmp_path / "cascade-npm.lock"
    lockfile.write_bytes(b"previous")

    def fail(*args, **kwargs):
        raise OSError("disk full")

    patch_module_attribute(monkeypatch, atomic_fs, "os", "replace", fail)
    row = update._validate_one_ecosystem("npm", tmp_path, tmp_path)
    assert lockfile.read_bytes() == b"previous"
    assert list(tmp_path.iterdir()) == [lockfile]
    assert row == {"ecosystem": "npm", "verdict": "ok", "error": None}
    assert "disk full" in caplog.text
    assert lockfile.name in caplog.text
