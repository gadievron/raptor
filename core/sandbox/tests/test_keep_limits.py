"""A child with ``keep_limits`` stays confined whatever the command line chose."""

import sys

import pytest

from core.sandbox import context, run, state
from core.sandbox.tests.capability import requires_landlock

pytestmark = [pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lanes"),
              pytest.mark.usefixtures("mount_view")]


@pytest.fixture
def chosen(monkeypatch):
    def choose(profile):
        monkeypatch.setattr(state, "_cli_sandbox_profile", profile)
        monkeypatch.setattr(state, "_cli_sandbox_disabled", profile == "none")
    return choose


@requires_landlock
@pytest.mark.fresh_process
@pytest.mark.parametrize("profile", ["none", "network-only"])
def test_profile_without_file_limits_does_not_reach_the_child(tmp_path, chosen, profile):
    chosen(profile)
    project, output, outside = (tmp_path / name for name in ("project", "output", "outside"))
    for folder in (project, output, outside):
        folder.mkdir()
    done = run(["/bin/sh", "-c", 'echo x > "$1/file"; echo x > "$2/file"', "sh",
                str(output), str(outside)],
               target=str(project), output=str(output), exclude_tmp_baseline=True,
               restrict_reads=True, keep_limits=True, capture_output=True, text=True)
    assert (output / "file").exists(), done.stderr
    assert (outside / "file").exists() is False
    assert done.sandbox_info["containment_tier"] != "none"
    assert "disable_consent" not in done.sandbox_info


@pytest.mark.parametrize(("command_line", "caller", "keep", "used"), [
    ("debug", None, True, "debug"), ("strict", "debug", True, "strict"),
    ("none", "debug", True, "debug"), ("network-only", None, True, "full"),
    (None, "debug", True, "debug"),
    ("none", "debug", False, "none"), ("network-only", None, False, "network-only")])
def test_only_profiles_without_file_limits_are_set_aside(
        tmp_path, monkeypatch, chosen, command_line, caller, keep, used):
    seen = []
    chosen(command_line)
    real = context._make_preexec_fn
    monkeypatch.setattr(context, "_make_preexec_fn", lambda limits, **options: (
        seen.append(options.get("seccomp_profile")) or real(limits, **options)))
    with context.sandbox(profile=caller, keep_limits=keep, target=str(tmp_path)):
        pass
    assert seen
    assert set(seen) == {context.PROFILES[used]["seccomp"] or None}
