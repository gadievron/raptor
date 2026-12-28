"""The dry run finds the detected JDK beside a models config, too."""

from types import SimpleNamespace
from unittest import mock

from core.build import toolchain
from core.build.build_detector import BuildDetector
from core.testing.bound_settings import split_settings


def test_detected_jdk_stands_in_the_command(tmp_path):
    launched = []

    def record(command, **options):
        launched.append((split_settings(command), options["env"]["JAVA_HOME"]))
        return SimpleNamespace(returncode=0, stderr="", stdout="")

    jdk = str(tmp_path / "jdk")
    with (mock.patch("core.build.build_detector._sandbox_run", record),
          mock.patch.dict(toolchain.DETECTORS, JAVA_HOME=lambda: jdk)):
        assert BuildDetector(tmp_path)._dry_run(tmp_path / "script.py", language="java") == []
    ((settings, command), in_environment), = launched
    assert settings == {"JAVA_HOME": jdk} and in_environment == jdk
    assert command[-1] == str(tmp_path / "script.py")
