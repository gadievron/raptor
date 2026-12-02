"""The project ``user-agent`` / ``ua-tag`` settings: wire-profile
attribution policy persisted per project.

Plain configuration (not a trust grant — attribution is operator
policy in every mode; evidence stays minted regardless). Pinned here:

* registry validation — mode words and valid manual strings round-trip;
  junk is refused at write time; schema validation agrees.
* lenient READ (``_parse_settings``) — a hand-edited invalid value is
  dropped on parse; ``resolve_wire_profile`` stays the authoritative
  (loud) gate.
* the generic reader (``active_project_setting``) — resolves the RUN
  PIN's project; pinned-to-none is authoritative; no setting is None.
* end-to-end — a project setting steers ``resolve_wire_profile`` and a
  per-run value beats it.

Hermetic: temp projects dir via patched ``PROJECTS_DIR``; run pins are
marker files in per-test temp run dirs.
"""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from core.project.project import SETTINGS_REGISTRY, ProjectManager
from core.project.schema import _validate_project
from core.project.trust import active_project_setting
from core.run.wire_profile import resolve_wire_profile


class WireProfileSettingsFixture(unittest.TestCase):
    """Temp projects dir with one active project."""

    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        self.root = root
        self.projects_dir = root / "projects"
        target = root / "code"
        target.mkdir()
        self.mgr = ProjectManager(projects_dir=self.projects_dir)
        self.mgr.create("p", str(target), output_dir=str(root / "out"))
        self.mgr.set_active("p")
        patcher = patch("core.project.project.PROJECTS_DIR",
                        self.projects_dir)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _pinned_run_dir(self, name: str, project="p") -> Path:
        run_dir = self.root / name
        run_dir.mkdir()
        (run_dir / ".raptor-run.json").write_text(json.dumps({
            "command": "web",
            "status": "running",
            "project": project,
            "project_source": "argv",
        }))
        return run_dir


class TestRegistryValidation(WireProfileSettingsFixture):
    def test_registry_lists_both_keys(self):
        self.assertIn("user-agent", SETTINGS_REGISTRY)
        self.assertIn("ua-tag", SETTINGS_REGISTRY)

    def test_valid_values_round_trip(self):
        proj = self.mgr.load("p")
        for value in ("default", "auto", "curl/8.0"):
            proj.set_setting("user-agent", value)
            self.assertEqual(proj.get_setting("user-agent"), value)
        proj.set_setting("ua-tag", "PT 12345")
        self.assertEqual(proj.get_setting("ua-tag"), "PT 12345")
        self.assertTrue(proj.unset_setting("user-agent"))
        self.assertIsNone(proj.get_setting("user-agent"))
        self.assertTrue(proj.unset_setting("ua-tag"))
        self.assertFalse(proj.unset_setting("ua-tag"))

    def test_junk_is_refused_at_write_time(self):
        proj = self.mgr.load("p")
        for bad in ("bad\nua", "x" * 257, "uaé"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                proj.set_setting("user-agent", bad)
        for bad in ("a(b)", "a;b", "x" * 65):
            with self.assertRaises(ValueError, msg=repr(bad)):
                proj.set_setting("ua-tag", bad)

    def test_settings_view_includes_both_keys(self):
        proj = self.mgr.load("p")
        view = proj.settings_view()
        self.assertIn("user-agent", view)
        self.assertIn("ua-tag", view)

    def test_schema_accepts_valid_and_rejects_invalid(self):
        base = {"version": 4, "name": "p", "target": "/t",
                "output_dir": "/o"}
        for settings in ({"user-agent": "default"},
                         {"user-agent": "auto"},
                         {"user-agent": "curl/8.0"},
                         {"ua-tag": "PT 12345"}):
            ok, errs = _validate_project(
                {**base, "settings": settings})
            self.assertTrue(ok, errs)
        for settings in ({"user-agent": "bad\nua"},
                         {"user-agent": ""},
                         {"ua-tag": "a(b)"},
                         {"ua-tag": "x" * 65}):
            ok, errs = _validate_project(
                {**base, "settings": settings})
            self.assertFalse(ok, settings)

    def test_hand_edited_invalid_value_is_dropped_on_parse(self):
        # Lenient READ: _parse_settings drops what validation refuses;
        # resolve_wire_profile is the loud, authoritative gate.
        proj = self.mgr.load("p")
        proj.settings["user-agent"] = "bad\nua"
        proj.settings["ua-tag"] = "a(b)"
        self.mgr._save(proj)
        reloaded = self.mgr.load("p")
        self.assertIsNone(reloaded.get_setting("user-agent"))
        self.assertIsNone(reloaded.get_setting("ua-tag"))

    def test_hand_edited_valid_value_survives_parse(self):
        proj = self.mgr.load("p")
        proj.settings["user-agent"] = "auto"
        proj.settings["ua-tag"] = "PT 1"
        self.mgr._save(proj)
        reloaded = self.mgr.load("p")
        self.assertEqual(reloaded.get_setting("user-agent"), "auto")
        self.assertEqual(reloaded.get_setting("ua-tag"), "PT 1")


class TestReader(WireProfileSettingsFixture):
    def _set(self, key, value):
        self.mgr.update_setting("p", key, value)

    def test_pinned_run_reads_the_setting(self):
        self._set("user-agent", "curl/8.0")
        run_dir = self._pinned_run_dir("run-a")
        self.assertEqual(
            active_project_setting("user-agent", run_dir=run_dir),
            "curl/8.0")

    def test_no_setting_is_none(self):
        run_dir = self._pinned_run_dir("run-b")
        self.assertIsNone(
            active_project_setting("ua-tag", run_dir=run_dir))

    def test_pinned_to_none_ignores_active_project(self):
        self._set("ua-tag", "PT 1")
        run_dir = self._pinned_run_dir("run-c", project=None)
        self.assertIsNone(
            active_project_setting("ua-tag", run_dir=run_dir))

    def test_ambient_active_project_when_no_run_dir(self):
        self._set("ua-tag", "PT 2")
        self.assertEqual(active_project_setting("ua-tag"), "PT 2")


class TestResolutionEndToEnd(WireProfileSettingsFixture):
    def test_project_setting_steers_the_profile(self):
        self.mgr.update_setting("p", "user-agent", "proj/1.0")
        self.mgr.update_setting("p", "ua-tag", "PT 9")
        run_dir = self._pinned_run_dir("run-a")
        profile = resolve_wire_profile(run_dir=run_dir)
        self.assertEqual(profile.ua_mode, "manual")
        self.assertEqual(profile.user_agent, "proj/1.0 (PT 9)")
        self.assertEqual(profile.tag, "PT 9")

    def test_per_run_value_beats_the_project(self):
        self.mgr.update_setting("p", "user-agent", "proj/1.0")
        run_dir = self._pinned_run_dir("run-b")
        profile = resolve_wire_profile("flag/2.0", run_dir=run_dir)
        self.assertEqual(profile.user_agent, "flag/2.0")

    def test_projectless_run_is_the_default(self):
        self.mgr.update_setting("p", "user-agent", "proj/1.0")
        run_dir = self._pinned_run_dir("run-c", project=None)
        profile = resolve_wire_profile(run_dir=run_dir)
        self.assertEqual(profile.ua_mode, "default")


if __name__ == "__main__":
    unittest.main()
