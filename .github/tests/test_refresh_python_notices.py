"""Offline regression checks for automatic Python notice refreshes."""
from copy import deepcopy
import hashlib
import importlib
import sys
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

HERE = Path(__file__).resolve().parents[2] / ".devcontainer"
_expected_helper = (HERE / "refresh-python-notices.py").resolve()
with patch.object(sys, "path", [str(HERE), *sys.path]):
    REFRESH = importlib.import_module("refresh-python-notices")
if REFRESH.__file__ is None or Path(REFRESH.__file__).resolve() != _expected_helper:
    raise ImportError("Python notice refresher belongs to a different checkout")
if (REFRESH.__spec__ is None or REFRESH.__spec__.origin is None
        or Path(REFRESH.__spec__.origin).resolve() != _expected_helper):
    raise ImportError("Python notice refresher has a foreign import origin")


def source_archive(files):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return stream.getvalue()


class HelpTests(unittest.TestCase):
    def test_help_skips_download_and_metadata_imports(self):
        probe = """
import runpy
import sys
sys.argv.pop(0)
try:
    runpy.run_path(sys.argv[0], run_name="__main__")
finally:
    print(*sorted({"urllib.request", "email.parser", "tomllib"}.intersection(sys.modules)), file=sys.stderr)
"""
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-c", probe, str(_expected_helper), "--help"],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("--evidence-root", result.stdout)
        self.assertEqual(result.stderr.strip(), "")


class RefreshTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.evidence = self.root / "example-notices"
        self.evidence.mkdir()
        self.entry = {
            "name": "example", "version": "1.0", "license": "MIT", "license_spdx": "MIT",
            "metadata_directory": "example-1.0.dist-info", "notice_file": "example-LICENSE",
            "installed_filename": "LICENSE", "source_kind": "hash_checked_source_distribution",
            "source_path": "example-1.0/LICENSE", "sha256": "old",
        }
        self.manifest = self.evidence / "provenance.json"
        self.manifest.write_text(json.dumps({"schema_version": 1, "packages": [self.entry]}))
        self.notice = self.evidence / "example-LICENSE"
        self.notice.write_bytes(b"old notice")
        self.metadata = b"Name: example\nVersion: 2.0\nLicense-Expression: MIT\n"
        self.source = source_archive({"example-2.0/LICENSE": b"new upstream notice", "example-2.0/PKG-INFO": self.metadata})
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("example-2.0.dist-info/METADATA", self.metadata)
        self.wheel = stream.getvalue()
        self.release = {"urls": [
            {"packagetype": "sdist", "filename": "example-2.0.tar.gz", "url": "https://files.pythonhosted.org/source",
             "digests": {"sha256": hashlib.sha256(self.source).hexdigest()}},
            {"packagetype": "bdist_wheel", "filename": "example-2.0-py3-none-any.whl", "url": "https://files.pythonhosted.org/wheel",
             "digests": {"sha256": hashlib.sha256(self.wheel).hexdigest()}},
        ]}
        self.fetcher = patch.object(REFRESH, "fetch", side_effect=self.fetch)
        self.fetcher.start()
        self.addCleanup(self.fetcher.stop)

    def fetch(self, url):
        if url.endswith("/json"):
            return json.dumps(self.release).encode()
        return {"https://files.pythonhosted.org/source": self.source,
                "https://files.pythonhosted.org/wheel": self.wheel}[url]

    def refresh(self, check=False):
        return REFRESH.refresh(self.root, "example", "2.0", check)

    def test_version_bump_refreshes_metadata_notice_and_checksums(self):
        self.assertTrue(self.refresh())
        updated = json.loads(self.manifest.read_text())["packages"][0]
        self.assertEqual(updated["version"], "2.0")
        self.assertEqual(updated["metadata_directory"], "example-2.0.dist-info")
        self.assertEqual(updated["license_header"], "License-Expression")
        self.assertEqual(updated["sha256"], hashlib.sha256(self.notice.read_bytes()).hexdigest())
        self.assertEqual(self.notice.read_bytes(), b"new upstream notice")
        self.assertFalse(self.refresh(check=True))

    def test_refresh_reads_source_archive_once(self):
        with patch.object(REFRESH, "LimitedSource", wraps=REFRESH.LimitedSource) as opened:
            self.refresh()
        self.assertEqual(opened.call_count, 1)
        self.assertEqual(self.notice.read_bytes(), b"new upstream notice")

    def test_metadata_mismatch_precedes_oversized_notice(self):
        self.source = source_archive({
            "example-2.0/LICENSE": b"x" * (REFRESH.MAX_TEXT + 1),
            "example-2.0/PKG-INFO": self.metadata.replace(b"MIT", b"Apache-2.0"),
        })
        self.release["urls"][0]["digests"]["sha256"] = hashlib.sha256(self.source).hexdigest()
        with self.assertRaisesRegex(ValueError, "wheel and source metadata disagree"):
            self.refresh()

    def test_pinned_notice_reads_only_metadata_before_repository_lookup(self):
        entry = dict(self.entry, source_kind="pinned_upstream_repository")
        with (
            patch.object(REFRESH, "tar_files", wraps=REFRESH.tar_files) as read,
            patch.object(REFRESH, "repository_notice", return_value=(b"repository notice", {})) as lookup,
        ):
            updated, notice = REFRESH.refresh_entry(entry, "2.0")
        read.assert_called_once_with(self.source, {"example-2.0/PKG-INFO"})
        lookup.assert_called_once_with(entry, "2.0", self.source, "example-2.0")
        self.assertEqual(notice, b"repository notice")
        self.assertEqual(updated["source_archive_sha256"], hashlib.sha256(self.source).hexdigest())

    def test_check_never_writes(self):
        before = self.manifest.read_bytes()
        with self.assertRaisesRegex(ValueError, "needs refreshing"):
            self.refresh(check=True)
        self.assertEqual(before, self.manifest.read_bytes())
        self.assertEqual(self.notice.read_bytes(), b"old notice")

    def test_checksum_failure_preserves_evidence(self):
        self.source += b"changed"
        before = self.manifest.read_bytes()
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.refresh()
        self.assertEqual(before, self.manifest.read_bytes())
        self.assertEqual(self.notice.read_bytes(), b"old notice")

    def test_conflicting_wheel_and_source_licences_are_rejected(self):
        metadata = self.metadata.replace(b"MIT", b"Apache-2.0")
        with patch.object(REFRESH, "wheel_metadata", return_value=(metadata, "example-2.0.dist-info")):
            with self.assertRaisesRegex(ValueError, "wheel and source metadata disagree"):
                self.refresh()
        self.assertEqual(self.notice.read_bytes(), b"old notice")

    def test_consistent_changed_licence_refreshes_without_legal_review(self):
        metadata = self.metadata.replace(b"MIT", b"Apache-2.0")
        self.source = source_archive({"example-2.0/LICENSE": b"new terms", "example-2.0/PKG-INFO": metadata})
        self.release["urls"][0]["digests"]["sha256"] = hashlib.sha256(self.source).hexdigest()
        with patch.object(REFRESH, "wheel_metadata", return_value=(metadata, "example-2.0.dist-info")):
            self.refresh()
        updated = json.loads(self.manifest.read_text())["packages"][0]
        self.assertEqual(updated["license_spdx"], "Apache-2.0")
        self.assertEqual(self.notice.read_bytes(), b"new terms")

    def test_missing_notice_records_a_gap_and_preserves_old_reference(self):
        self.source = source_archive({"example-2.0/PKG-INFO": self.metadata})
        self.release["urls"][0]["digests"]["sha256"] = hashlib.sha256(self.source).hexdigest()
        self.refresh()
        updated = json.loads(self.manifest.read_text())["packages"][0]
        self.assertEqual(updated["status"], "unresolved")
        self.assertEqual(updated["version"], "2.0")
        self.assertIsNone(updated["sha256"])
        self.assertEqual(self.notice.read_bytes(), b"old notice")

    def test_release_does_not_cache_visited_members(self):
        data = source_archive({"README": b"text", "LICENSE": b"notice"})
        opened = []

        def track(*args, **kwargs):
            archive = tarfile.open(*args, **kwargs)
            opened.append(archive)
            return archive

        with patch.object(REFRESH, "tarfile", wraps=tarfile) as reader:
            reader.open.side_effect = track
            result = REFRESH.tar_files(data, {"LICENSE"})
        self.assertEqual(result, {"LICENSE": b"notice"})
        self.assertEqual(len(opened), 1)
        self.assertFalse(opened[0].members)

    def test_source_layout_change_requires_review(self):
        with self.assertRaisesRegex(ValueError, "source layout changed"):
            REFRESH.tar_files(self.source, {"example-2.0/COPYING"})

    def test_duplicate_members_are_rejected(self):
        data = source_archive({"LICENSE": b"first"})
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as archive:
            for _ in range(2):
                member = tarfile.TarInfo("LICENSE")
                member.size = 1
                archive.addfile(member, io.BytesIO(b"x"))
        self.assertTrue(data)
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            REFRESH.tar_files(stream.getvalue(), {"LICENSE"})

    def test_archive_symlink_is_rejected(self):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as archive:
            member = tarfile.TarInfo("LICENSE")
            member.type = tarfile.SYMTYPE
            member.linkname = "/etc/passwd"
            archive.addfile(member)
        with self.assertRaisesRegex(ValueError, "unsafe"):
            REFRESH.tar_files(stream.getvalue(), {"LICENSE"})

    def _installed_site(self, *names, version="2.0"):
        site = self.root / "site"
        for name in names:
            info = site / f"{name}-{version}.dist-info"
            info.mkdir(parents=True)
            metadata = self.metadata.replace(b"Version: 2.0", f"Version: {version}".encode())
            metadata = metadata.replace(b"Name: example", f"Name: {name}".encode())
            (info / "METADATA").write_bytes(metadata)
        return site

    def test_installed_versions_are_read_without_importing_packages(self):
        site = self._installed_site("example")
        self.assertEqual(REFRESH.installed_versions(self.root, site), {"example": "2.0"})

    def test_batch_validation_precedes_writes(self):
        first = REFRESH.plan_refresh(self.root, "example", "2.0")
        with self.assertRaisesRegex(ValueError, "expected one"):
            plans = [first, REFRESH.plan_refresh(self.root, "unknown", "2.0")]
            REFRESH.apply_plans(plans)
        self.assertEqual(self.notice.read_bytes(), b"old notice")

    def test_unchanged_installed_version_needs_no_network(self):
        site = self._installed_site("example", version="1.0")
        argv = ["refresh", "--evidence-root", str(self.root), "--site-packages", str(site), "--if-version-changed"]
        with patch("sys.argv", argv), patch.object(REFRESH, "fetch", side_effect=AssertionError("unexpected network")):
            REFRESH.main()
        self.assertEqual(self.notice.read_bytes(), b"old notice")

    def test_installed_version_bump_automatically_refreshes(self):
        site = self._installed_site("example")
        argv = ["refresh", "--evidence-root", str(self.root), "--site-packages", str(site), "--if-version-changed"]
        with patch("sys.argv", argv):
            REFRESH.main()
        self.assertEqual(json.loads(self.manifest.read_text())["packages"][0]["version"], "2.0")
        self.assertEqual(self.notice.read_bytes(), b"new upstream notice")

    def test_batch_rechecks_only_changed_manifest_and_reloads_next_invocation(self):
        other = self.root / "other-notices" / "provenance.json"
        other.parent.mkdir()
        other.write_text(json.dumps({"schema_version": 1, "packages": [
            dict(self.entry, name="Other_pkg", version="2.0"),
        ]}))
        site = self._installed_site("example", "other.pkg")
        argv = ["refresh", "--evidence-root", str(self.root), "--site-packages", str(site), "--if-version-changed"]
        read = Path.read_text
        with patch("sys.argv", argv), patch.object(Path, "read_text", autospec=True, side_effect=read) as reads:
            REFRESH.main()
            # Only the changed package needs a final comparison with the file on disk.
            self.assertCountEqual([c.args[0] for c in reads.call_args_list], [self.manifest, other, self.manifest])
            reads.reset_mock()
            with patch.object(REFRESH, "fetch", side_effect=AssertionError("unexpected network")):
                REFRESH.main()
            self.assertCountEqual([c.args[0] for c in reads.call_args_list], [self.manifest, other])
        self.assertEqual(self.notice.read_bytes(), b"new upstream notice")

    def test_version_skip_counts_all_schemas_but_only_schema_one_can_refresh(self):
        other = self.root / "other-notices" / "provenance.json"
        other.parent.mkdir()
        duplicate = dict(self.entry, name="EXAMPLE")
        argv = ["refresh", "--evidence-root", str(self.root), "--package", "example",
                "--version", "1.0", "--if-version-changed"]
        with patch("sys.argv", argv), patch.object(REFRESH, "refresh_entry", return_value=(self.entry, None)) as update:
            other.write_text(json.dumps({"schema_version": 2, "packages": [duplicate]}))
            REFRESH.main()
            update.assert_called_once_with(self.entry, "1.0")
            other.write_text(json.dumps({"schema_version": 1, "packages": [duplicate]}))
            with patch("sys.stderr", new_callable=io.StringIO) as error, self.assertRaises(SystemExit) as exc:
                REFRESH.main()
            self.assertEqual(exc.exception.code, 1)
            self.assertEqual(error.getvalue(), "Notice refresh failed: expected one reviewed Python notice recipe for this package\n")
            self.assertEqual(update.call_count, 1)

    def test_shared_manifest_plans_start_from_original_evidence(self):
        other = dict(self.entry, name="other", notice_file="other-LICENSE")
        self.manifest.write_text(json.dumps({"schema_version": 1, "packages": [self.entry, other]}))
        site = self._installed_site("example", "other")
        argv = ["refresh", "--evidence-root", str(self.root), "--site-packages", str(site)]
        with (
            patch("sys.argv", argv),
            patch.object(REFRESH, "refresh_entry", side_effect=lambda e, v: (dict(e, version=v), None)),
            patch.object(REFRESH, "apply_plans", return_value=True) as apply,
        ):
            REFRESH.main()
        plans, check = apply.call_args.args
        self.assertFalse(check)
        self.assertCountEqual([json.loads(plan[2])["packages"] for plan in plans], [
            [dict(self.entry, version="2.0"), other], [self.entry, dict(other, version="2.0")],
        ])

    def test_removed_dependencies_need_no_refresh(self):
        site = self.root / "empty-site"
        site.mkdir()
        self.assertEqual(REFRESH.installed_versions(self.root, site), {})

    def test_conflicting_metadata_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "conflicting"):
            REFRESH.identity(self.metadata + b"License: MIT\n")

    def test_unreviewed_repository_fallback_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "explicit reviewed recipe"):
            REFRESH.repository_notice(self.entry, "2.0", self.source, "example-2.0")

    def test_repository_fallback_requires_matching_source(self):
        entry = deepcopy(self.entry)
        entry["name"] = "opentelemetry-util-http"
        entry["license_spdx"] = "Apache-2.0"
        commit = "a" * 40
        def fetch(url):
            if "/git/ref/" in url:
                return json.dumps({"object": {"type": "commit", "sha": commit}}).encode()
            if url.endswith("pyproject.toml"):
                return b'[project]\nlicense = "Apache-2.0"\n'
            return b"different source"
        paths = ["src/opentelemetry/util/http/" + x for x in ("__init__.py", "httplib.py", "py.typed", "version.py")]
        source = source_archive({"example-2.0/" + p: b"source" for p in paths})
        with patch.object(REFRESH, "fetch", side_effect=fetch):
            with self.assertRaisesRegex(ValueError, "source differs"):
                REFRESH.repository_notice(entry, "2.0", source, "example-2.0")


if __name__ == "__main__":
    unittest.main()
