"""Detection metadata only: no generated command or wrapper executes."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest
import core.build.build_detector as module
from core.build.build_detector import BuildDetector

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, sha=None):
    actual = Path(module.__file__).resolve()
    assert actual == SRC / "core/build/build_detector.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_BUILD_CONTEXT_ROOT"), os.getenv("ANALYSIS_BUILD_CONTEXT_SHA"))


def _package(directory, build):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "package.json").write_text(json.dumps({"scripts": {"build": "owned-build"} if build else {}}))


def test_public_subdirectory_detection_uses_selected_manifest(tmp_path):
    app = tmp_path / "app"
    _package(app, False)
    result = BuildDetector(tmp_path).detect_build_system("javascript")
    assert result is not None
    assert (result.type, result.working_dir, result.detected_files) == ("npm", app, ["package.json"])
    assert result.command == "npm install"


@pytest.mark.parametrize("subdir,build,expected", [
    (False, False, "npm install"),
    (False, True, "npm install && npm run build"),
    (True, False, "npm install"),
    (True, True, "npm install && npm run build"),
], ids=["root-no-build", "root-build", "sub-no-build", "sub-build"])
def test_public_manifest_command_and_directory_are_one_context(tmp_path, subdir, build, expected):
    directory = tmp_path / "app" if subdir else tmp_path
    _package(directory, build)
    result = BuildDetector(tmp_path).detect_build_system("javascript")
    assert result is not None
    assert (result.type, result.working_dir, result.command) == ("npm", directory, expected)


@pytest.mark.parametrize("executable,expected", [
    (True, "./gradlew build -x test --no-daemon"),
    (False, "gradle build -x test --no-daemon"),
], ids=["executable-wrapper", "nonexecutable-wrapper"])
def test_public_subdirectory_gradle_wrapper_is_checked_at_working_directory(tmp_path, executable, expected):
    app = tmp_path / "app"
    app.mkdir()
    (app / "build.gradle").write_text("plugins {}\n")
    wrapper = app / "gradlew"
    wrapper.write_text("#!/bin/sh\nexit 0\n")
    wrapper.chmod(0o700 if executable else 0o600)
    result = BuildDetector(tmp_path).detect_build_system("java")
    assert result is not None
    assert (result.type, result.working_dir, result.command) == ("gradle", app, expected)


@pytest.mark.parametrize("root_build,sub_build", [(False, True), (True, False)],
                         ids=["root-install-sub-build", "root-build-sub-install"])
def test_root_manifest_selection_priority_is_preserved(tmp_path, root_build, sub_build):
    _package(tmp_path, root_build)
    _package(tmp_path / "app", sub_build)
    result = BuildDetector(tmp_path).detect_build_system("javascript")
    assert result is not None
    assert result.working_dir == tmp_path
    assert result.command == ("npm install && npm run build" if root_build else "npm install")


@pytest.mark.parametrize("root_build,sub_build", [(False, True), (True, False)],
                         ids=["root-install-sub-build", "root-build-sub-install"])
def test_explicit_subordinate_context_does_not_read_conflicting_root_manifest(tmp_path, root_build, sub_build):
    _package(tmp_path, root_build)
    app = tmp_path / "app"
    _package(app, sub_build)
    detector = BuildDetector(tmp_path)
    result = detector._check_build_system("javascript", "npm", detector.BUILD_SYSTEMS["javascript"]["npm"], base=app)
    assert result is not None
    assert result.working_dir == app
    assert result.command == ("npm install && npm run build" if sub_build else "npm install")


def test_root_wrapper_cannot_vouch_for_subordinate_missing_wrapper(tmp_path):
    wrapper = tmp_path / "gradlew"
    wrapper.write_text("#!/bin/sh\nexit 0\n")
    wrapper.chmod(0o700)
    app = tmp_path / "app"
    app.mkdir()
    (app / "build.gradle").write_text("plugins {}\n")
    detector = BuildDetector(tmp_path)
    result = detector._check_build_system("java", "gradle", detector.BUILD_SYSTEMS["java"]["gradle"], base=app)
    assert result is not None
    assert (result.working_dir, result.command) == (app, "gradle build -x test --no-daemon")


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("root,sha", [(str(SRC), None), (None, "0" * 64)], ids=["root-only", "sha-only"])
def test_partial_pins_refused(root, sha):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(root, sha)
