"""What the package managers are given instead of the project's own files."""

from __future__ import annotations

import json

try:
    import tomllib
except ImportError:
    import tomli as tomllib

from packages.sca.resolvers._cargo_manifest import (
    copy_cargo_manifests, resolution_manifest,
)
from packages.sca.resolvers._package_json import copy_package_json
from packages.sca.resolvers.bundler import literal_gemfile


def test_cargo_folder_named_like_the_stub_is_left_out(tmp_path):
    project, dest = tmp_path / "project", tmp_path / "dest"
    (project / "raptor_stub.rs").mkdir(parents=True)
    dest.mkdir()
    for folder in (project, project / "raptor_stub.rs"):
        (folder / "Cargo.toml").write_text("[package]\nname = 'a'\n")
    copy_cargo_manifests(project, dest)
    assert sorted(p.name for p in dest.iterdir()) == ["Cargo.toml", "raptor_stub.rs"]
    assert (dest / "raptor_stub.rs").is_file()


def test_package_json_goes_without_what_starts_programs(tmp_path):
    source, copy = tmp_path / "package.json", tmp_path / "copy.json"
    source.write_text(json.dumps({
        "name": "a", "dependencies": {"b": "1"}, "overrides": {"c": "2"},
        "scripts": {"preinstall": "x"}, "packageManager": "pnpm@1.0.0",
        "devEngines": {}, "engines": {"node": "1"},
        "pnpm": {"executionEnv": {}, "configDependencies": {},
                 "patchedDependencies": {}, "overrides": {"d": "3"}}}))
    copy_package_json(source, copy)
    assert json.loads(copy.read_text()) == {
        "name": "a", "dependencies": {"b": "1"}, "overrides": {"c": "2"},
        "pnpm": {"overrides": {"d": "3"}}}


def test_cargo_manifest_names_no_program():
    reduced = tomllib.loads(resolution_manifest(
        "[package]\nname = 'a'\nversion = '1.0.0'\nbuild = 'build.rs'\n"
        "[lib]\nproc-macro = true\n[[bin]]\nname = 'x'\n"
        "[profile.dev]\nopt-level = 3\n[dependencies]\nb = '1'\n"))
    assert reduced == {
        "package": {"name": "a", "version": "1.0.0", "build": False},
        "lib": {"name": "raptor_stub", "path": "raptor_stub.rs"},
        "dependencies": {"b": "1"}}


def test_gemfile_lines_that_need_ruby_are_named():
    lines = ("gemspec", 'eval_gemfile "more"', 'gem "a", *args',
             'gem "b", git: "https://example.com/b"')
    gemfile, skipped = literal_gemfile(
        "File.write('x', '')\ngem 'rack'\n" + "\n".join(lines))
    assert gemfile == "source 'https://rubygems.org'\ngem 'rack'\n"
    assert skipped == lines
