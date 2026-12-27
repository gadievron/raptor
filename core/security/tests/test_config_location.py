"""Which paths can decide what the models config is, and which cannot."""

import os

import pytest

from core.security.config_location import (
    ConfigLocationError,
    config_location,
    refuse_config_overlap,
)


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("RAPTOR_CONFIG", raising=False)
    return home


@pytest.mark.parametrize("exists", [False, True])
def test_default_location_covers_only_what_leads_to_it(home, exists):
    folder = home / ".config/raptor"
    if exists:
        folder.mkdir(parents=True)
        (folder / "models.json").write_text("{}")
    location = config_location()
    for path in (folder / "models.json", folder, folder.parent, home, home.parent, "/"):
        assert location.covered_by(path), path
    for path in (home / "out/run", home / ".config/other", home / ".configs", folder / "sub"):
        assert not location.covered_by(path), path


def test_config_directly_in_home_leaves_every_subfolder_usable(home, monkeypatch):
    monkeypatch.setenv("RAPTOR_CONFIG", str(home / "models.json"))
    (home / "raptor/out/run").mkdir(parents=True)
    location = config_location()
    assert location.covered_by(home)
    for path in ("raptor", "raptor/out", "raptor/out/run", "new"):
        assert not location.covered_by(home / path)
        refuse_config_overlap(home / path, what="destination")
    for path in (home, home / "models.json", home / "models.json/run"):
        with pytest.raises(ConfigLocationError, match="Choose another folder"):
            refuse_config_overlap(path, what="destination")


def test_default_location_counts_while_another_config_is_in_use(home, tmp_path, monkeypatch):
    """The next run may be started without the variable."""
    other = tmp_path / "elsewhere/models.json"
    monkeypatch.setenv("RAPTOR_CONFIG", str(other))
    location = config_location()
    folder = home / ".config/raptor"
    for path in (folder / "models.json", folder, folder.parent, home, other.parent, other):
        assert location.covered_by(path), path
    assert not location.covered_by(home / "out/run")
    with pytest.raises(ConfigLocationError) as refusal:
        refuse_config_overlap(home / ".config", what="destination")
    assert str(other) in str(refusal.value) and str(folder) in str(refusal.value)


def test_every_link_on_the_way_is_covered(home, tmp_path):
    middle, last = tmp_path / "middle", tmp_path / "last"
    middle.mkdir()
    (last / "raptor").mkdir(parents=True)
    (middle / "hop").symlink_to(last)
    (home / ".config").symlink_to(middle / "hop")
    location = config_location()
    # Replacing the link in ``middle`` redirects the config just as well.
    for path in (home, middle, last, last / "raptor"):
        assert location.covered_by(path), path
    assert not location.covered_by(tmp_path / "beside")


def test_relative_and_dotted_spellings(home, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a/b").mkdir(parents=True)
    (tmp_path / "link").symlink_to("a/b")
    monkeypatch.setenv("RAPTOR_CONFIG", "link/../models.json")
    location = config_location()
    assert location.file == str(tmp_path / "a/models.json")
    assert location.covered_by(tmp_path / "a")
    assert location.covered_by("a")
    assert location.covered_by(tmp_path / "home/..")


def test_identity_is_compared_not_only_the_name(home, tmp_path):
    (home / ".config/raptor").mkdir(parents=True)
    (tmp_path / "alias").symlink_to(home / ".config")
    location = config_location()
    assert location.covered_by(tmp_path / "alias")
    descriptor = os.open(tmp_path / "alias", os.O_RDONLY)
    try:
        assert location.covered_by_descriptor(descriptor)
    finally:
        os.close(descriptor)


def test_uncertain_location_is_refused(home):
    (home / ".config").symlink_to(home / ".config")
    with pytest.raises(ConfigLocationError, match="could not be determined"):
        config_location()
    (home / ".config").unlink()
    if os.geteuid() == 0:
        return
    (home / ".config").mkdir(mode=0o000)
    try:
        with pytest.raises(ConfigLocationError, match="could not be determined"):
            config_location()
    finally:
        (home / ".config").chmod(0o700)


def test_inside_the_default_folder_is_refused_for_moves(home, monkeypatch):
    folder = home / ".config/raptor"
    with pytest.raises(ConfigLocationError):
        refuse_config_overlap(folder / "runs/one", what="destination")
    monkeypatch.setenv("RAPTOR_CONFIG", str(home / "models.json"))
    with pytest.raises(ConfigLocationError):
        refuse_config_overlap(folder / "runs/one", what="destination")
    refuse_config_overlap(home / ".config/other", what="destination")


def test_folder_known_under_another_name_is_recognised(home, tmp_path, monkeypatch):
    """A bind mount: the names differ and nothing resolves one to the other."""
    folder = home / ".config/raptor"
    (folder / "runs").mkdir(parents=True)
    alias = tmp_path / "mounted"
    alias.symlink_to(folder)
    monkeypatch.setattr(os.path, "realpath", os.path.abspath)
    assert config_location().covered_by(alias)
    for path in (alias, alias / "runs", alias / "runs/new"):
        with pytest.raises(ConfigLocationError):
            refuse_config_overlap(path, what="destination")
