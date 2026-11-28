"""The ``.active`` bookmark reader surfaces a symlink target that is
registry-dir CONTENT, not project-layer output: anything that can write
the registry dir can point the link at an arbitrary string. The reader
must re-validate the derived name against the project-name grammar, and
the display surfaces must never emit a raw unvalidated target."""

import io
from contextlib import redirect_stdout

import pytest

from core.project.cli import (
    _print_layer_header,
    _print_sessions,
    _read_bookmark,
)
from core.project.project import ProjectManager


@pytest.fixture(autouse=True)
def _own_registry(tmp_path, monkeypatch):
    """Keep the session-registry read off the caller's live registry."""
    monkeypatch.setenv("RAPTOR_REGISTRY_HOME", str(tmp_path / "registry"))


def _mgr(tmp_path, link_target=None):
    proj_dir = tmp_path / "projects"
    proj_dir.mkdir()
    if link_target is not None:
        (proj_dir / ".active").symlink_to(link_target)
    return ProjectManager(projects_dir=proj_dir)


class TestReadBookmarkValidation:
    def test_valid_name_round_trips(self, tmp_path):
        assert _read_bookmark(_mgr(tmp_path, "myproj.json")) == "myproj"

    def test_missing_link_reads_none(self, tmp_path):
        assert _read_bookmark(_mgr(tmp_path)) is None

    def test_dot_dot_target_refused(self, tmp_path):
        # '"..json"' passes the suffix/separator checks but derives the
        # name '..' — path-shaped, never a project name.
        assert _read_bookmark(_mgr(tmp_path, "..json")) is None

    def test_control_bytes_refused(self, tmp_path):
        assert _read_bookmark(
            _mgr(tmp_path, "evil\x1b[2Jname.json")) is None

    def test_bare_suffix_refused(self, tmp_path):
        # ".json" alone derives the empty name.
        assert _read_bookmark(_mgr(tmp_path, ".json")) is None

    def test_dot_start_refused(self, tmp_path):
        assert _read_bookmark(_mgr(tmp_path, ".hidden.json")) is None

    def test_legacy_grammar_name_stays_displayable(self, tmp_path):
        # Pre-tightening bookmarks may name projects legal only under
        # the legacy grammar (e.g. '..' sequences mid-name); they are
        # charset-bounded, so they keep surfacing.
        assert (_read_bookmark(_mgr(tmp_path, "old..proj.json"))
                == "old..proj")


class TestDisplaySurfaces:
    def test_layer_header_never_emits_hostile_target(self, tmp_path):
        mgr = _mgr(tmp_path, "evil\x1b[2Jname.json")
        # A matching project file keeps the link non-dangling, so the
        # layered resolution's dangling-link cleanup never masks the
        # reader's own validation.
        (mgr.projects_dir / "evil\x1b[2Jname.json").write_text("{}")
        out = io.StringIO()
        with redirect_stdout(out):
            _print_layer_header(mgr, "other")
        assert "\x1b" not in out.getvalue()
        assert "last activated" not in out.getvalue()

    def test_sessions_footer_never_emits_hostile_target(
            self, tmp_path, monkeypatch):
        mgr = _mgr(tmp_path, "..json")
        # One live row so the footer prints (empty registries return
        # before it).
        monkeypatch.setattr(
            "core.project.sessions.read_sessions",
            lambda **_kw: {4242: {"project": "p", "since": "now",
                                  "_state": "live"}})
        out = io.StringIO()
        with redirect_stdout(out):
            _print_sessions(mgr)
        text = out.getvalue()
        assert "Last-activated default: (none)" in text
        assert "'..'" not in text
