"""Tests for smart ``raptor project create`` — catalog-driven
detection + tuning block + ``--require-target-type`` strict-CI
gate (QoL #18)."""

from __future__ import annotations

import contextlib
import io
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from core.project.cli import (
    _detect_target_type,
    _format_project_tuning,
    main,
)
from core.run.target_types import CatalogEntry


class TestDetectTargetType(unittest.TestCase):
    """Smart-create's catalog wrapper — pure best-effort, never
    raises."""

    def test_c_userspace_daemon_tree_detected(self):
        with TemporaryDirectory() as d:
            target = Path(d)
            (target / "configure.ac").write_text("")
            (target / "Makefile.am").write_text("")
            (target / "src").mkdir()
            (target / "src" / "main.c").write_text("")
            entry = _detect_target_type(str(target))
            self.assertIsNotNone(entry)
            self.assertEqual(entry.name, "c.userspace-daemon")

    def test_python_web_app_tree_detected(self):
        with TemporaryDirectory() as d:
            target = Path(d)
            (target / "manage.py").write_text("")
            (target / "settings.py").write_text("")
            (target / "urls.py").write_text("")
            entry = _detect_target_type(str(target))
            self.assertIsNotNone(entry)
            self.assertEqual(entry.name, "python.web-app")

    def test_empty_target_falls_back_to_generic(self):
        with TemporaryDirectory() as d:
            entry = _detect_target_type(d)
            self.assertIsNotNone(entry)
            self.assertEqual(entry.name, "generic")

    def test_catalog_exception_returns_none_silently(self):
        # Substrate failure must not propagate — create must not
        # refuse over a catalog substrate bug.
        with patch(
            "core.run.target_types.load",
            side_effect=RuntimeError("catalog broken"),
        ):
            entry = _detect_target_type("/tmp/anything")
            self.assertIsNone(entry)


class TestFormatProjectTuning(unittest.TestCase):
    """Renderer — list of lines to print after the create
    confirmation. Caller decides where they land."""

    def test_full_entry_renders_all_sections(self):
        entry = CatalogEntry(
            name="c.userspace-daemon",
            semgrep_packs_default=("security-audit", "owasp-top-ten"),
            attack_surface_high=("src/http", "src/net"),
            pipeline_recommended=("understand-map", "scan", "agentic"),
        )
        lines = _format_project_tuning(entry)
        joined = "\n".join(lines)
        self.assertIn("Target type: c.userspace-daemon", joined)
        self.assertIn("security-audit, owasp-top-ten", joined)
        self.assertIn("src/http, src/net", joined)
        self.assertIn("understand-map → scan → agentic", joined)

    def test_minimal_entry_only_renders_present_sections(self):
        # Catalog author shipped only ``name`` + packs — the
        # other sections should NOT print empty rows.
        entry = CatalogEntry(
            name="minimal",
            semgrep_packs_default=("security-audit",),
        )
        lines = _format_project_tuning(entry)
        joined = "\n".join(lines)
        self.assertIn("Target type: minimal", joined)
        self.assertIn("security-audit", joined)
        # No cost/time/dirs/pipeline sections — assert on the
        # CONTAINER labels (``Expected:``, ``preferred dirs``,
        # ``Recommended pipeline``) rather than substrings of
        # values; ``min`` would false-match ``minimal``.
        self.assertNotIn("$", joined)
        self.assertNotIn("Expected:", joined)
        self.assertNotIn("preferred dirs", joined)
        self.assertNotIn("Recommended pipeline", joined)

    def test_name_only_entry_renders_target_type(self):
        entry = CatalogEntry(
            name="cost-only",
        )
        lines = _format_project_tuning(entry)
        joined = "\n".join(lines)
        self.assertIn("Target type: cost-only", joined)
        self.assertNotIn("$", joined)


class TestCreateIntegration(unittest.TestCase):
    """End-to-end ``raptor project create`` — captures stdout and
    asserts the tuning block appears at the right place."""

    def _run_create(self, target_path: str, *extra_args):
        """Run ``main`` with mocked ProjectManager and capture
        stdout. Returns the captured output string."""
        with patch("core.project.cli.ProjectManager") as MockMgr:
            instance = MockMgr.return_value
            instance.create.return_value = type("P", (), {
                "name": "smart-test",
                "output_dir": "/tmp/smart-test-out",
                "binaries": [],
            })()
            argv = [
                "raptor-project", "create", "smart-test",
                "--target", target_path,
            ] + list(extra_args)
            buf = io.StringIO()
            with patch("sys.argv", argv):
                with contextlib.redirect_stdout(buf):
                    main()
            return buf.getvalue()

    def test_c_daemon_target_prints_tuning_block(self):
        with TemporaryDirectory() as d:
            target = Path(d)
            (target / "configure.ac").write_text("")
            (target / "src").mkdir()
            (target / "src" / "main.c").write_text("")
            (target / "Makefile.am").write_text("")
            out = self._run_create(str(target))
            self.assertIn("Created project 'smart-test'", out)
            self.assertIn("Target type: c.userspace-daemon", out)
            # Suggested packs present.
            self.assertIn("security-audit", out)
            # Suggested dirs present.
            self.assertIn("src/http", out)

    def test_empty_target_prints_generic_tuning(self):
        with TemporaryDirectory() as d:
            out = self._run_create(d)
            self.assertIn("Created project", out)
            self.assertIn("Target type: generic", out)


class TestRequireTargetTypeGate(unittest.TestCase):
    """``--require-target-type`` — strict-CI assertion that
    detection picked a specific entry. Mismatch refuses to
    create."""

    def _run_create_expecting_exit(self, target_path: str, *extra_args):
        """Like ``_run_create`` but expects SystemExit; returns
        (stdout, exit_code)."""
        with patch("core.project.cli.ProjectManager") as MockMgr:
            instance = MockMgr.return_value
            instance.create.return_value = type("P", (), {
                "name": "x", "output_dir": "/tmp/x", "binaries": [],
            })()
            argv = [
                "raptor-project", "create", "x",
                "--target", target_path,
            ] + list(extra_args)
            buf = io.StringIO()
            with patch("sys.argv", argv):
                with contextlib.redirect_stdout(buf):
                    try:
                        main()
                        return buf.getvalue(), 0
                    except SystemExit as e:
                        return buf.getvalue(), int(e.code or 0)

    def test_matching_required_type_proceeds(self):
        with TemporaryDirectory() as d:
            target = Path(d)
            (target / "configure.ac").write_text("")
            (target / "Makefile.am").write_text("")
            (target / "src").mkdir()
            (target / "src" / "main.c").write_text("")
            out, exit_code = self._run_create_expecting_exit(
                str(target),
                "--require-target-type", "c.userspace-daemon",
            )
            self.assertEqual(exit_code, 0)
            self.assertIn("Created project", out)

    def test_mismatched_required_type_refuses(self):
        with TemporaryDirectory() as d:
            target = Path(d)
            (target / "manage.py").write_text("")
            (target / "settings.py").write_text("")
            (target / "urls.py").write_text("")
            out, exit_code = self._run_create_expecting_exit(
                str(target),
                "--require-target-type", "c.userspace-daemon",
            )
            self.assertEqual(exit_code, 1)
            # Operator-readable error.
            self.assertIn("mismatch", out)
            self.assertIn("c.userspace-daemon", out)  # required
            self.assertIn("python.web-app", out)      # detected
            # Project should NOT have been created — refusing the
            # gate means the ProjectManager.create call never
            # happens.
            self.assertNotIn("Created project", out)


class TestBinaryDominantTargets(unittest.TestCase):
    """Compiled-artifact trees route to the ``binary`` catalog
    entry — create/adopt recommend the binary lane instead of the
    source-tree pattern scanners."""

    _ELF = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8

    def _artifact_tree(self, d: str, count: int = 6) -> Path:
        target = Path(d)
        for i in range(count):
            (target / f"tool{i}").write_bytes(self._ELF)
        return target

    def test_elf_tree_detected_as_binary(self):
        with TemporaryDirectory() as d:
            entry = _detect_target_type(str(self._artifact_tree(d)))
            self.assertIsNotNone(entry)
            self.assertEqual(entry.name, "binary")

    def test_binary_entry_recommends_binary_lane(self):
        with TemporaryDirectory() as d:
            entry = _detect_target_type(str(self._artifact_tree(d)))
            joined = "\n".join(_format_project_tuning(entry))
            self.assertIn("Target type: binary", joined)
            self.assertIn(
                "Recommended pipeline: binary → understand-study", joined)
            self.assertNotIn("scan → agentic", joined)

    def test_source_tree_with_stray_artifact_keeps_source_type(self):
        # A real source tree with one built a.out beside it must
        # keep its source-tree classification.
        with TemporaryDirectory() as d:
            target = Path(d)
            for i in range(6):
                (target / f"mod{i}.c").write_text("int x;\n")
            (target / "a.out").write_bytes(self._ELF)
            entry = _detect_target_type(str(target))
            self.assertIsNotNone(entry)
            self.assertNotEqual(entry.name, "binary")

    def test_unreadable_files_tolerated(self):
        # chmod-000 sibling must not break classification (skipped
        # for non-root; a root runner reads 4 non-magic bytes,
        # which is equally non-evidence).
        with TemporaryDirectory() as d:
            target = self._artifact_tree(d, count=5)
            locked = target / "locked"
            locked.write_bytes(b"data")
            locked.chmod(0)
            try:
                entry = _detect_target_type(str(target))
            finally:
                locked.chmod(0o600)
            self.assertIsNotNone(entry)
            self.assertEqual(entry.name, "binary")

    def _run_create(self, target_path: str, *extra_args: str) -> str:
        with patch("core.project.cli.ProjectManager") as MockMgr:
            instance = MockMgr.return_value
            instance.create.return_value = type("P", (), {
                "name": "bin-test",
                "output_dir": "/tmp/bin-test-out",
                "binaries": [],
            })()
            argv = [
                "raptor-project", "create", "bin-test",
                "--target", target_path,
            ] + list(extra_args)
            buf = io.StringIO()
            with patch("sys.argv", argv):
                with contextlib.redirect_stdout(buf):
                    main()
            return buf.getvalue()

    def test_create_prints_binary_lane_recommendation(self):
        with TemporaryDirectory() as d:
            out = self._run_create(str(self._artifact_tree(d)))
            self.assertIn("Created project", out)
            self.assertIn("Target type: binary", out)
            self.assertIn("binary → understand-study", out)
            self.assertNotIn("scan → agentic", out)

    def test_single_file_elf_target_detected_as_binary(self):
        # ``--target ./firmware.elf`` — a single compiled-artifact
        # file classifies by its own magic.
        with TemporaryDirectory() as d:
            fw = Path(d) / "firmware.elf"
            fw.write_bytes(self._ELF)
            entry = _detect_target_type(str(fw))
            self.assertIsNotNone(entry)
            self.assertEqual(entry.name, "binary")

    def test_require_target_type_binary_assertable(self):
        # The new name is assertable through the strict-CI gate.
        with TemporaryDirectory() as d:
            out = self._run_create(
                str(self._artifact_tree(d)),
                "--require-target-type", "binary",
            )
            self.assertIn("Created project", out)
            self.assertIn("Target type: binary", out)

    def test_adopt_prints_binary_lane_recommendation(self):
        with patch("core.project.cli.ProjectManager") as MockMgr, \
                patch("core.project.cli._acquire_mutation_lock",
                      return_value=None):
            instance = MockMgr.return_value
            instance.add_directory.return_value = 1
            with TemporaryDirectory() as d, TemporaryDirectory() as run_dir:
                target = self._artifact_tree(d)
                argv = [
                    "raptor-project", "adopt", "bin-adopt", run_dir,
                    "--target", str(target),
                ]
                buf = io.StringIO()
                with patch("sys.argv", argv):
                    with contextlib.redirect_stdout(buf):
                        main()
                out = buf.getvalue()
                self.assertIn("Adopted 1 run(s)", out)
                self.assertIn("Target type: binary", out)
                self.assertIn("binary → understand-study", out)

    def test_adopt_source_target_output_unchanged(self):
        with patch("core.project.cli.ProjectManager") as MockMgr, \
                patch("core.project.cli._acquire_mutation_lock",
                      return_value=None):
            instance = MockMgr.return_value
            instance.add_directory.return_value = 1
            with TemporaryDirectory() as d, TemporaryDirectory() as run_dir:
                target = Path(d)
                for i in range(4):
                    (target / f"mod{i}.py").write_text("x = 1\n")
                argv = [
                    "raptor-project", "adopt", "src-adopt", run_dir,
                    "--target", str(target),
                ]
                buf = io.StringIO()
                with patch("sys.argv", argv):
                    with contextlib.redirect_stdout(buf):
                        main()
                out = buf.getvalue()
                self.assertIn("Adopted 1 run(s)", out)
                # No tuning block for non-binary targets — adopt's
                # existing output is preserved.
                self.assertNotIn("Target type:", out)
                self.assertNotIn("Recommended pipeline:", out)


class TestRefusalLockDiscipline(unittest.TestCase):
    """The require-target-type refusal cleans up the lock-minted
    output dir. The lock file must be RELEASED before it is unlinked:
    unlinking a held lock inode lets a contender re-mint a fresh
    inode at the same path — two "exclusive" holders."""

    def test_lock_released_before_lock_file_unlinked(self):
        import fcntl
        import os

        events: dict = {}
        orig_unlink = Path.unlink

        def probing_unlink(self, missing_ok=False):
            # Empirical probe: flock conflicts across open file
            # descriptions even in one process, so a fresh fd can
            # tell whether the lock is still held at unlink time.
            if self.name == ".op.lock" and self.exists():
                fd = os.open(self, os.O_RDWR)
                try:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        events["free_at_unlink"] = True
                    except OSError:
                        events["free_at_unlink"] = False
                finally:
                    os.close(fd)
            return orig_unlink(self, missing_ok=missing_ok)

        with TemporaryDirectory() as d, TemporaryDirectory() as base:
            target = Path(d)
            (target / "manage.py").write_text("")
            (target / "settings.py").write_text("")
            (target / "urls.py").write_text("")
            out_dir = Path(base) / "proj-x"
            argv = [
                "raptor-project", "create", "x",
                "--target", str(target),
                "--output-dir", str(out_dir),
                "--require-target-type", "c.userspace-daemon",
            ]
            buf = io.StringIO()
            with patch("sys.argv", argv), \
                    patch.object(Path, "unlink", probing_unlink), \
                    contextlib.redirect_stdout(buf):
                with self.assertRaises(SystemExit) as ctx:
                    main()
            self.assertEqual(int(ctx.exception.code or 0), 1)
            self.assertIn("mismatch", buf.getvalue())
            # The probe fired, and the lock was already free.
            self.assertIn("free_at_unlink", events)
            self.assertTrue(events["free_at_unlink"])
            # Cleanup still complete: no half-created dir remains.
            self.assertFalse(out_dir.exists())


if __name__ == "__main__":
    unittest.main()
