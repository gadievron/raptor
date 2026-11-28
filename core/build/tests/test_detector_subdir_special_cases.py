"""Depth-1 fallback vs the repo-root special-case probes.

The gradle-wrapper and npm-build-script special cases probed
``self.repo_path`` while the synthesized command RUNS in
``working_dir`` — so a wrapper-only Gradle project living one
directory down degraded to system ``gradle`` (FileNotFoundError at
build time), and a script-less npm manifest in a subdirectory kept
``npm run build`` instead of the documented install-only fallback.
Both probes must follow ``working_dir``, like the cmake / autotools
special cases already do.
"""

from __future__ import annotations

import json
from pathlib import Path

from core.build.build_detector import BuildDetector


def _gradle_wrapper_project(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "build.gradle").write_text("// build\n")
    gradlew = root / "gradlew"
    gradlew.write_text("#!/bin/sh\nexit 0\n")
    gradlew.chmod(0o755)


class TestGradleWrapperProbeFollowsWorkingDir:
    def test_wrapper_only_in_subdir_keeps_wrapper_command(
        self, tmp_path: Path,
    ) -> None:
        repo = tmp_path / "repo"
        _gradle_wrapper_project(repo / "app")
        bs = BuildDetector(repo).detect_build_system("java")
        assert bs is not None
        assert bs.working_dir == repo / "app"
        assert "./gradlew" in bs.command

    def test_wrapper_at_root_unchanged(self, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        _gradle_wrapper_project(repo)
        bs = BuildDetector(repo).detect_build_system("java")
        assert bs is not None
        assert "./gradlew" in bs.command

    def test_missing_wrapper_in_subdir_uses_system_gradle(
        self, tmp_path: Path,
    ) -> None:
        repo = tmp_path / "repo"
        (repo / "app").mkdir(parents=True)
        (repo / "app" / "build.gradle").write_text("// build\n")
        bs = BuildDetector(repo).detect_build_system("java")
        assert bs is not None
        assert "gradlew" not in bs.command


class TestNpmBuildScriptProbeFollowsWorkingDir:
    def test_scriptless_manifest_in_subdir_installs_only(
        self, tmp_path: Path,
    ) -> None:
        repo = tmp_path / "repo"
        (repo / "web").mkdir(parents=True)
        (repo / "web" / "package.json").write_text(
            json.dumps({"name": "x", "scripts": {"test": "true"}}))
        bs = BuildDetector(repo).detect_build_system("javascript")
        assert bs is not None
        assert bs.working_dir == repo / "web"
        assert "run build" not in bs.command

    def test_build_script_in_subdir_keeps_build_step(
        self, tmp_path: Path,
    ) -> None:
        repo = tmp_path / "repo"
        (repo / "web").mkdir(parents=True)
        (repo / "web" / "package.json").write_text(
            json.dumps({"name": "x", "scripts": {"build": "tsc"}}))
        bs = BuildDetector(repo).detect_build_system("javascript")
        assert bs is not None
        assert "run build" in bs.command
