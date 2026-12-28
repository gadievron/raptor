"""An OpenAnt core inside the scanned project is input, not a tool."""
import pytest

from packages.openant import scanner
from packages.openant.config import OpenAntConfig


def test_an_openant_core_of_the_project_is_refused(tmp_path):
    project, outside = tmp_path / "work/project", tmp_path / "work/oa"
    core = project / "oa"
    for folder in (core, outside):
        folder.mkdir(parents=True)
    with pytest.raises(scanner.OpenAntCoreConsentError, match="scanned project"):
        scanner.enforce_core_consent(core, consented=True, target_path=str(project))
    config = OpenAntConfig(core_path=core)
    with pytest.raises(RuntimeError, match="scanned project"):
        scanner._build_command(project, tmp_path / "out", config)
    with pytest.raises(RuntimeError, match="scanned project"):
        scanner.run_openant_parse(project, tmp_path / "out", config)
    assert scanner.enforce_core_consent(outside, consented=True, target_path=str(project))["consent"] == "operator-flag"


def test_a_core_of_the_project_in_the_environment_is_ignored(tmp_path, monkeypatch):
    from core.startup.project_path import leave_out_project_tools
    monkeypatch.setenv("PATH", "/usr/bin")
    monkeypatch.setenv("OPENANT_CORE", str(tmp_path / "oa"))
    assert leave_out_project_tools(tmp_path) == ["OPENANT_CORE"]
