"""What the package managers are given instead of the project's own files."""

from __future__ import annotations

from packages.sca.resolvers._cargo_manifest import copy_cargo_manifests


def test_cargo_folder_named_like_the_stub_is_left_out(tmp_path):
    project, dest = tmp_path / "project", tmp_path / "dest"
    (project / "raptor_stub.rs").mkdir(parents=True)
    dest.mkdir()
    for folder in (project, project / "raptor_stub.rs"):
        (folder / "Cargo.toml").write_text("[package]\nname = 'a'\n")
    copy_cargo_manifests(project, dest)
    assert sorted(p.name for p in dest.iterdir()) == ["Cargo.toml", "raptor_stub.rs"]
    assert (dest / "raptor_stub.rs").is_file()
