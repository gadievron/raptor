"""The launcher's credential route is no proof of a model.

``raptor.py fuzz`` gives its child such a route even when no key, no config and
no Ollama server exists. The crash agent then has no primary model, and must
prepare findings for manual review instead of ending the run.
"""

from types import SimpleNamespace

from core.llm.detection import LLMAvailability
from core.llm.providers import ClaudeCodeProvider
from packages.llm_analysis import crash_agent


def test_route_without_a_model_is_the_prep_only_case(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(crash_agent, "detect_llm_availability", lambda: LLMAvailability(
        external_llm=True, claude_code=False, llm_available=True))
    monkeypatch.setattr(crash_agent, "LLMConfig", lambda: SimpleNamespace(primary_model=None))
    agent = crash_agent.CrashAnalysisAgent(binary_path=tmp_path / "t", out_dir=tmp_path / "out")
    assert isinstance(agent.llm, ClaudeCodeProvider)
    assert agent.llm_config is None
    assert "No LLM available" in capsys.readouterr().err
