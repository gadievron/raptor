"""A saved database is used again only for the same source content."""

import os
import subprocess

import pytest

from packages.codeql import source_identity
from packages.codeql.source_identity import (
    changed_since, manifest_digest, saved_for_other_source, source_manifest,
)


def _key(tree, skip=None):
    return manifest_digest(tree, source_manifest(tree, skip))


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    (root / "src" / "main.c").write_bytes(b"/*" + b"x" * 9000 + b"*/ int a = 1;\n")
    return root


def _rewrite(path, content):
    """The same size and modification time: only the content tells."""
    before = path.stat()
    assert len(content) == before.st_size
    path.write_bytes(content)
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))


def test_same_content_same_key_even_after_touch(tree):
    key = _key(tree)
    os.utime(tree / "src" / "main.c")
    assert _key(tree) == key


def test_same_size_edit_after_the_first_blocks(tree):
    key = _key(tree)
    path = tree / "src" / "main.c"
    _rewrite(path, path.read_bytes().replace(b"a = 1", b"a = 2"))
    assert _key(tree) != key


def test_files_beyond_the_first_thousand(tree):
    for number in range(1500):
        (tree / "src" / f"f{number:04}.c").write_text("int x;\n")
    key = _key(tree)
    for name in ("f0000.c", "f0700.c", "f1499.c"):
        (tree / "src" / name).write_text("int y;\n")
        changed = _key(tree)
        assert changed != key
        key = changed


def _git(tree, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                   cwd=tree, check=True, capture_output=True)


@pytest.mark.parametrize("edited", ["ignored/gen.c", "new.c", "sub/lib.c", "assumed.c"])
def test_git_does_not_hide_an_edit(tree, edited):
    (tree / ".gitignore").write_text("ignored/\n")
    for name in ("ignored/gen.c", "sub/lib.c", "assumed.c"):
        (tree / name).parent.mkdir(exist_ok=True)
        (tree / name).write_text("int a = 1;\n")
    for command in (
        "-C sub init -q", "-C sub add .", "-C sub commit -qm sub",
        "init -q", "add .", "commit -qm all", "update-index --assume-unchanged assumed.c",
    ):
        _git(tree, *command.split())
    (tree / "new.c").write_text("int a = 1;\n")
    key = _key(tree)
    (tree / edited).write_text("int a = 2;\n")
    assert _key(tree) != key


def test_folders_that_used_to_be_left_out_count(tree):
    for folder in ("build", "node_modules", "venv"):
        (tree / folder).mkdir()
        key = _key(tree)
        (tree / folder / "a.py").write_text("a = 1\n")
        assert _key(tree) != key


@pytest.mark.parametrize("change", ["add", "delete", "rename", "swap-names", "move-to-folder", "empty-folder"])
def test_every_change_of_the_file_list_counts(tree, change):
    (tree / "a.c").write_text("int a;\n")
    (tree / "b.c").write_text("int b;\n")
    key = _key(tree)
    if change == "add":
        (tree / "c.c").write_text("")
    elif change == "delete":
        (tree / "b.c").unlink()
    elif change == "rename":
        (tree / "b.c").rename(tree / "c.c")
    elif change == "swap-names":
        (tree / "a.c").rename(tree / "t")
        (tree / "b.c").rename(tree / "a.c")
        (tree / "t").rename(tree / "b.c")
    elif change == "move-to-folder":
        (tree / "b.c").rename(tree / "src" / "b.c")
    else:
        (tree / "empty").mkdir()
    assert _key(tree) != key


def test_a_link_with_another_target_counts(tree):
    (tree / "a.c").write_text("int a;\n")
    link = tree / "used.c"
    link.symlink_to("a.c")
    key = _key(tree)
    link.unlink()
    link.symlink_to("src/main.c")
    assert _key(tree) != key


@pytest.mark.parametrize("name", [".git/tool.py", ".git/refs/x.py", "lib/.git/objects/x.py"])
def test_source_files_in_git_folders_count(tree, name):
    path = tree / name
    path.parent.mkdir(parents=True)
    path.write_text("a = 1\n")
    (tree / "linked").symlink_to(".git/HEAD")
    (tree / ".git").mkdir(exist_ok=True)
    (tree / ".git" / "HEAD").write_text("one")
    key = _key(tree)
    path.write_text("a = 2\n")
    changed = _key(tree)
    assert changed != key
    (tree / ".git" / "HEAD").write_text("two")
    assert _key(tree) != changed


def test_git_data_and_own_database_folder_do_not_count(tree):
    own = tree / "databases"
    own.mkdir()
    (tree / ".git").mkdir()
    key = _key(tree, own)
    (own / "x.bin").write_text("x")
    for name in ("index", "index.lock", "v1.2", "pre-commit.sample", "pack-1.idx"):
        (tree / ".git" / name).write_text("x")
    (tree / ".git" / "refs").mkdir()
    assert _key(tree, own) == key


def test_a_link_to_a_file_outside_counts_with_its_content(tree, tmp_path):
    outside = tmp_path / "shared.h"
    outside.write_text("#define A 1\n")
    (tree / "shared.h").symlink_to(outside)
    (tree / "again.c").symlink_to("src/main.c")
    key = _key(tree)
    assert _key(tree) == key
    outside.write_text("#define A 2\n")
    assert _key(tree) != key


@pytest.mark.parametrize("kind", ["folder-outside", "unreadable"])
def test_unknown_content_never_gives_the_same_key(tree, tmp_path, monkeypatch, kind):
    if kind == "folder-outside":
        (tmp_path / "other").mkdir()
        (tree / "other").symlink_to(tmp_path / "other")
    else:
        def refuse(_path):
            raise PermissionError
        monkeypatch.setattr(source_identity, "_file_digest", refuse)
    assert source_manifest(tree) is None
    assert _key(tree) != _key(tree)


def test_unchanged_files_are_read_once_per_process(tree, monkeypatch):
    monkeypatch.setattr(source_identity, "_RECENT_NS", -10**18)
    key = _key(tree)
    with monkeypatch.context() as patched:
        patched.setattr(source_identity.hashlib, "sha256", _only_for_the_manifest)
        assert _key(tree) == key
    path = tree / "src" / "main.c"
    _rewrite(path, path.read_bytes().replace(b"a = 1", b"a = 3"))
    assert _key(tree) != key


def _only_for_the_manifest(*initial):
    import _hashlib
    assert initial, "a file was read again"
    return _hashlib.openssl_sha256(*initial)


def test_a_recently_changed_file_is_not_remembered(tree):
    path = str(tree / "src" / "main.c")
    source_manifest(tree)
    assert path not in source_identity._REMEMBERED


def test_changes_during_a_build(tree):
    before = source_manifest(tree)
    assert not changed_since(tree, before, new_files_allowed=False)
    (tree / "main.o").write_text("object")
    assert changed_since(tree, before, new_files_allowed=False)
    assert not changed_since(tree, before, new_files_allowed=True)
    (tree / "src" / "main.c").write_text("int b;\n")
    assert changed_since(tree, before, new_files_allowed=True)
    assert changed_since(tree, None, new_files_allowed=True)


def test_a_recorded_database_of_other_source_is_recognised(tree, tmp_path, monkeypatch):
    from core.config import RaptorConfig
    root = tmp_path / "saved"
    monkeypatch.setattr(RaptorConfig, "get_codeql_db_dir", staticmethod(lambda: root))
    fits = root / _key(tree) / "cpp-db"
    assert not saved_for_other_source(fits, tree)
    assert saved_for_other_source(fits.with_name(".kept-cpp-1-ab"), tree)
    assert saved_for_other_source(root / "0123456789abcdef" / "cpp-db", tree)
    assert not saved_for_other_source(tmp_path / "own" / "cpp-db", tree)
    (tree / "src" / "main.c").write_text("int b;\n")
    assert saved_for_other_source(fits, tree)
