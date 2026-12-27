"""Static build detection reads owned markers; returned commands never execute."""
import hashlib
import json
import os
from pathlib import Path

import pytest
from core.build import build_detector as module

SRC = Path(__file__).resolve().parents[3]
NPM_BUILD = "npm install && npm run build"
GRADLE_BUILD = "gradle build -x test --no-daemon"
WRAPPER_BUILD = "./gradlew build -x test --no-daemon"


def _origin(root=None, sha=None):
    actual = Path(module.__file__).resolve()
    assert actual == SRC / "core/build/build_detector.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_BUILD_FILEKIND_ROOT"), os.getenv("ANALYSIS_BUILD_FILEKIND_SHA"))


def _package(path, *, script=True):
    path.mkdir(parents=True, exist_ok=True)
    data = {"name": "owned-static-fixture", "version": "1.0.0",
            "scripts": {"build": "echo SOURCE_METADATA_ONLY"} if script else {}}
    (path / "package.json").write_text(json.dumps(data), encoding="utf-8")


def _gradle(path):
    path.mkdir(parents=True, exist_ok=True)
    (path / "build.gradle").write_text("plugins { id 'java' }\n", encoding="utf-8")


def test_directory_marker_cannot_hide_actual_child_build_root(tmp_path):
    (tmp_path / "package.json").mkdir()
    app = tmp_path / "app"
    _package(app)
    detected = module.BuildDetector(tmp_path).detect_build_system("javascript")
    child = module.BuildDetector(app).detect_build_system("javascript")
    # Both original public metadata observations precede behavioral assertions.
    assert detected is not None and child is not None
    assert detected.working_dir == app
    assert child.working_dir == app
    assert detected.type == child.type == "npm"
    assert detected.command == child.command == NPM_BUILD
    assert detected.detected_files == ["package.json"]


@pytest.mark.parametrize("marker,language,kind", [
    ("package.json", "javascript", "npm"),
    ("package-lock.json", "javascript", "npm"),
    ("build.gradle", "java", "gradle"),
    ("gradlew", "java", "gradle"),
], ids=["npm-manifest", "npm-lock", "gradle-marker", "gradle-wrapper-marker"])
def test_only_regular_marker_evidence_can_stop_depth_one_fallback(tmp_path, marker, language, kind):
    (tmp_path / marker).mkdir()
    app = tmp_path / "app"
    _package(app) if language == "javascript" else _gradle(app)
    detected = module.BuildDetector(tmp_path).detect_build_system(language)
    child = module.BuildDetector(app).detect_build_system(language)
    assert detected is not None and child is not None
    assert detected.working_dir == child.working_dir == app
    assert detected.type == child.type == kind
    assert detected.command == child.command == (NPM_BUILD if kind == "npm" else GRADLE_BUILD)


def test_directory_wrapper_is_not_an_executable_gradle_script(tmp_path):
    _gradle(tmp_path)
    wrapper = tmp_path / "gradlew"
    wrapper.mkdir(mode=0o755)
    wrapper.chmod(0o755)
    detected = module.BuildDetector(tmp_path).detect_build_system("java")
    assert detected is not None and detected.type == "gradle"
    assert detected.working_dir == tmp_path
    assert detected.command == GRADLE_BUILD
    assert detected.detected_files == ["build.gradle"]


def test_owned_executable_wrapper_keeps_existing_command(tmp_path):
    _gradle(tmp_path)
    wrapper = tmp_path / "gradlew"
    content = b"#!/bin/sh\nexit 0\n"
    wrapper.write_bytes(content)
    wrapper.chmod(0o755)
    detected = module.BuildDetector(tmp_path).detect_build_system("java")
    assert detected is not None and detected.command == WRAPPER_BUILD
    assert detected.working_dir == tmp_path
    assert detected.detected_files == ["build.gradle", "gradlew"]
    assert wrapper.read_bytes() == content


def test_owned_nonexecutable_wrapper_keeps_existing_system_fallback(tmp_path):
    _gradle(tmp_path)
    wrapper = tmp_path / "gradlew"
    wrapper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    wrapper.chmod(0o644)
    detected = module.BuildDetector(tmp_path).detect_build_system("java")
    assert detected is not None and detected.command == GRADLE_BUILD
    assert detected.working_dir == tmp_path


def test_existing_owned_file_symlink_policy_is_preserved(tmp_path):
    _gradle(tmp_path)
    target = tmp_path / "owned-wrapper"
    content = b"#!/bin/sh\nexit 0\n"
    target.write_bytes(content)
    target.chmod(0o755)
    (tmp_path / "gradlew").symlink_to(target.name)
    detected = module.BuildDetector(tmp_path).detect_build_system("java")
    assert detected is not None and detected.command == WRAPPER_BUILD
    assert detected.working_dir == tmp_path
    assert target.read_bytes() == content


def test_owned_directory_symlink_does_not_become_a_wrapper_script(tmp_path):
    _gradle(tmp_path)
    target = tmp_path / "owned-directory"
    target.mkdir(mode=0o755)
    (tmp_path / "gradlew").symlink_to(target.name, target_is_directory=True)
    detected = module.BuildDetector(tmp_path).detect_build_system("java")
    assert detected is not None and detected.command == GRADLE_BUILD
    assert detected.detected_files == ["build.gradle"]


def test_real_root_marker_still_wins_over_child_builds(tmp_path):
    _package(tmp_path)
    _package(tmp_path / "app")
    detected = module.BuildDetector(tmp_path).detect_build_system("javascript")
    assert detected is not None and detected.working_dir == tmp_path
    assert detected.command == NPM_BUILD


def test_real_root_without_build_script_keeps_install_only(tmp_path):
    _package(tmp_path, script=False)
    detected = module.BuildDetector(tmp_path).detect_build_system("javascript")
    assert detected is not None and detected.working_dir == tmp_path
    assert detected.command == "npm install"


def test_subordinate_scriptless_manifest_keeps_qualified_working_directory_behavior(tmp_path):
    app = tmp_path / "app"
    _package(app, script=False)
    detected = module.BuildDetector(tmp_path).detect_build_system("javascript")
    assert detected is not None and detected.working_dir == app
    assert detected.command == "npm install"


@pytest.mark.parametrize("marker,language,kind", [
    ("package.json", "javascript", "npm"), ("build.gradle", "java", "gradle"),
], ids=["npm-directory-only", "gradle-directory-only"])
def test_documented_static_marker_helper_refuses_directory_only_evidence(tmp_path, marker, language, kind):
    (tmp_path / marker).mkdir()
    detector = module.BuildDetector(tmp_path)
    config = module.BuildDetector.BUILD_SYSTEMS[language][kind]
    result = detector._check_build_system(language, kind, config, base=tmp_path)
    assert result is None


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("root,sha", [(str(SRC), None), (None, "0" * 64)], ids=["root-only", "sha-only"])
def test_partial_pins_refused(root, sha):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(root, sha)
