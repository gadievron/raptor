"""Offline tests for version-scoped container notice additions."""
import contextlib
import hashlib
import importlib
import subprocess
import sys
from unittest.mock import patch as _import_path
import io
import json
from pathlib import Path
import tempfile
import unittest


HERE = Path(__file__).resolve().parents[2] / ".devcontainer"
_expected_helper = (HERE / "install-npm-notices.py").resolve()
with _import_path.object(sys, "path", [str(HERE), *sys.path]):
    INSTALLER = importlib.import_module("install-npm-notices")
if INSTALLER.__file__ is None or Path(INSTALLER.__file__).resolve() != _expected_helper:
    raise ImportError("npm notice helper belongs to a different checkout")
if (INSTALLER.__spec__ is None or INSTALLER.__spec__.origin is None
        or Path(INSTALLER.__spec__.origin).resolve() != _expected_helper):
    raise ImportError("npm notice helper has a foreign import origin")


class HelpTests(unittest.TestCase):
    def test_help_skips_installation_imports(self):
        probe = """
import runpy
import sys
sys.argv.pop(0)
try:
    runpy.run_path(sys.argv[0], run_name="__main__")
finally:
    print(*sorted({"hashlib", "json"}.intersection(sys.modules)), file=sys.stderr)
"""
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-c", probe, str(_expected_helper), "--help"],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("--package-root", result.stdout)
        self.assertEqual(result.stderr.strip(), "")


class NoticeTests(unittest.TestCase):
    EVIDENCE = HERE / "npm-notices"
    EXPECTED_COUNT = 4
    UNRESOLVED: str | None = None

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "npm"
        self.root.mkdir()
        self.evidence = self.EVIDENCE
        self.manifest = json.loads((self.evidence / "provenance.json").read_text())
        self.manager = self.manifest.get("package_manager") or {
            "name": "npm", "version": self.manifest["npm_version"],
            "dependency_directory": "node_modules",
        }
        self.dependencies = self.root / self.manager.get("dependency_directory", "node_modules")
        (self.root / "package.json").write_text(json.dumps({
            "name": self.manager["name"], "version": self.manager["version"],
        }))
        for entry in self.manifest["packages"]:
            package = self.package(entry)
            package.mkdir(parents=True, exist_ok=True)
            (package / "package.json").write_text(json.dumps({k: entry[k] for k in ("name", "version", "license")}))

    def package(self, entry):
        return self.root if entry.get("at_root") is True else self.dependencies / entry["name"]

    def install(self):
        with contextlib.redirect_stderr(io.StringIO()) as output:
            count = INSTALLER.install(self.root, self.evidence)
        return count, output.getvalue()

    def test_exact_evidence_and_unresolved_gap_survive_repeated_install(self):
        for _ in range(2):
            count, warning = self.install()
            self.assertEqual(count, self.EXPECTED_COUNT)
            if self.UNRESOLVED:
                self.assertIn(self.UNRESOLVED, warning)
            else:
                self.assertEqual(warning, "")
            for entry in self.manifest["packages"]:
                package = self.package(entry)
                if entry["status"] == "unresolved":
                    self.assertEqual([p.name for p in package.iterdir()], ["package.json"])
                else:
                    data = (package / entry["installed_filename"]).read_bytes()
                    self.assertEqual(data, (self.evidence / entry["notice_file"]).read_bytes())
                    self.assertEqual(hashlib.sha256(data).hexdigest(), entry["sha256"])

    def test_late_package_mismatch_leaves_all_packages_untouched(self):
        entry = self.manifest["packages"][-1]
        (self.package(entry) / "package.json").write_text('{}')
        with self.assertRaisesRegex(ValueError, "package (?:manager version )?changed"):
            self.install()
        self.assertFalse(list(self.root.rglob("NOTICE")))
        self.assertFalse(list(self.root.rglob("LICENSE*")))

    def test_manager_update_requires_evidence_review(self):
        (self.root / "package.json").write_text(json.dumps({
            "name": self.manager["name"], "version": "99.0.0",
        }))
        with self.assertRaisesRegex(ValueError, "package manager version changed"):
            self.install()

    def test_existing_different_notice_is_preserved(self):
        entry = self.manifest["packages"][-1]
        target = self.package(entry) / entry["installed_filename"]
        target.write_bytes(b"new upstream notice")
        with self.assertRaisesRegex(ValueError, "overwrite"):
            self.install()
        self.assertEqual(target.read_bytes(), b"new upstream notice")

    def test_symlink_cannot_redirect_notice_write(self):
        entry = self.manifest["packages"][-1]
        target = self.package(entry) / entry["installed_filename"]
        outside = Path(self.temp.name) / "outside"
        outside.write_bytes(b"keep")
        target.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.install()
        self.assertEqual(outside.read_bytes(), b"keep")

    def test_modified_evidence_is_rejected_before_writes(self):
        import shutil
        copy = Path(self.temp.name) / "evidence"
        shutil.copytree(self.evidence, copy)
        entry = self.manifest["packages"][-1]
        (copy / entry["notice_file"]).write_bytes(b"modified")
        self.evidence = copy
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.install()
        self.assertFalse(list(self.root.rglob("NOTICE")))
        self.assertFalse(list(self.root.rglob("LICENSE*")))


class CorepackNoticeTests(NoticeTests):
    EVIDENCE = HERE / "corepack-notices"
    EXPECTED_COUNT = 1
    UNRESOLVED = None


class PnpmNoticeTests(NoticeTests):
    EVIDENCE = HERE / "pnpm-notices"
    EXPECTED_COUNT = 5
    UNRESOLVED = "@reflink/reflink"

    def test_wrong_manager_identity_is_rejected(self):
        (self.root / "package.json").write_text(json.dumps({
            "name": "npm", "version": self.manager["version"],
        }))
        with self.assertRaisesRegex(ValueError, "package manager version changed"):
            self.install()


if __name__ == "__main__":
    unittest.main()
