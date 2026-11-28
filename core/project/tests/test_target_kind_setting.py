"""The project ``target-kind`` setting: run-start consumption.

Regression: the setting was documented, validated, and persisted — and
read by nothing. The live channel bypassed the store entirely
(``--target-kind`` flag → ``RAPTOR_TARGET_KIND`` env), so persisting the
setting the registry invites you to persist did nothing. Pinned here:

* ``apply_project_target_kind`` exports the persisted kind through the
  same env channel the flag uses, with a banner, only when the run's
  target matches the project's target (one-target rule);
* precedence — a pre-set ``RAPTOR_TARGET_KIND`` env (the existing
  ``resolve_target_kind`` contract) and a non-auto per-run flag both
  suppress the setting; a persisted ``auto`` exports nothing.

Hermetic: temp projects dir via patched ``PROJECTS_DIR``; the env slot
is snapshotted per test.
"""

import argparse
import contextlib
import io
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from core.config import RaptorConfig
from core.project.project import ProjectManager
from core.project.trust import (
    active_project_target_kind,
    apply_project_target_kind,
)


def _ns(**kw):
    base = {"target_kind": "auto", "repo": None}
    base.update(kw)
    return argparse.Namespace(**base)


class TargetKindFixture(unittest.TestCase):
    """Temp projects dir with one active project + env slot guard."""

    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        self.projects_dir = root / "projects"
        target = root / "code"
        target.mkdir()
        self.target = target
        self.mgr = ProjectManager(projects_dir=self.projects_dir)
        self.mgr.create("p", str(target), output_dir=str(root / "out"))
        self.mgr.set_active("p")
        patcher = patch("core.project.project.PROJECTS_DIR",
                        self.projects_dir)
        patcher.start()
        self.addCleanup(patcher.stop)
        saved = os.environ.get(RaptorConfig.ENV_TARGET_KIND)

        def _restore():
            if saved is None:
                os.environ.pop(RaptorConfig.ENV_TARGET_KIND, None)
            else:
                os.environ[RaptorConfig.ENV_TARGET_KIND] = saved
        self.addCleanup(_restore)
        os.environ.pop(RaptorConfig.ENV_TARGET_KIND, None)

    def _apply(self, ns=None, target=None, banner=True):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            applied = apply_project_target_kind(
                ns if ns is not None else _ns(),
                banner=banner,
                target_path=target or self.target)
        return applied, out.getvalue()

    def _set_kind(self, label):
        self.mgr.update_setting("p", "target-kind", label)


class TestConsumption(TargetKindFixture):
    def test_setting_exported_and_bannered(self):
        self._set_kind("library")
        applied, out = self._apply()
        self.assertEqual(applied, "library")
        self.assertEqual(os.environ.get(RaptorConfig.ENV_TARGET_KIND),
                         "library")
        self.assertIn("project target-kind: library", out)
        self.assertIn("--target-kind overrides", out)

    def test_no_setting_is_a_noop(self):
        applied, out = self._apply()
        self.assertIsNone(applied)
        self.assertNotIn(RaptorConfig.ENV_TARGET_KIND, os.environ)
        self.assertEqual(out, "")

    def test_persisted_auto_exports_nothing(self):
        """``auto`` is equivalent to no setting — per-target manifest
        detection stands, no env export, no banner."""
        self._set_kind("auto")
        applied, out = self._apply()
        self.assertIsNone(applied)
        self.assertNotIn(RaptorConfig.ENV_TARGET_KIND, os.environ)
        self.assertEqual(out, "")

    def test_per_run_flag_wins(self):
        """A non-auto per-run flag governs (the flag path exports the
        env itself); the setting stays out of the way silently."""
        self._set_kind("hybrid")
        applied, out = self._apply(_ns(target_kind="application"))
        self.assertIsNone(applied)
        self.assertNotIn(RaptorConfig.ENV_TARGET_KIND, os.environ)
        self.assertEqual(out, "")

    def test_preexisting_env_wins(self):
        """``RAPTOR_TARGET_KIND`` set in CI / scripts already overrides
        the CLI (``resolve_target_kind``) — the project setting must
        not clobber it."""
        self._set_kind("hybrid")
        os.environ[RaptorConfig.ENV_TARGET_KIND] = "application"
        applied, out = self._apply()
        self.assertIsNone(applied)
        self.assertEqual(os.environ[RaptorConfig.ENV_TARGET_KIND],
                         "application")
        self.assertEqual(out, "")

    def test_one_target_rule_drops_with_notice(self):
        """The classification is asserted for ONE target: a run against
        a different tree ignores the setting, loudly."""
        self._set_kind("library")
        other = Path(self._tmp.name) / "elsewhere"
        other.mkdir()
        applied, out = self._apply(target=other)
        self.assertIsNone(applied)
        self.assertNotIn(RaptorConfig.ENV_TARGET_KIND, os.environ)
        self.assertIn("IGNORED", out)

    def test_no_active_project_is_a_noop(self):
        self.mgr.set_active(None)
        applied, out = self._apply()
        self.assertIsNone(applied)
        self.assertEqual(out, "")

    def test_resolver_reads_the_setting(self):
        self.assertIsNone(active_project_target_kind())
        self._set_kind("hybrid")
        self.assertEqual(active_project_target_kind(), "hybrid")


if __name__ == "__main__":
    unittest.main()
