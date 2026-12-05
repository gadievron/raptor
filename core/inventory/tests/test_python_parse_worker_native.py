"""Real owned parser dispatch; unavailable native floors are not proof."""
import sys
import pytest
from core.inventory.python_parse_worker import parse_captured_python


@pytest.mark.linux_native
def test_owned_parser_executes_with_enforced_limits_without_target_import(tmp_path, monkeypatch):
    if not sys.platform.startswith("linux"):
        pytest.skip("Hard address-space enforcement requires the admitted Linux backend")
    from core.sandbox import context
    dispatch = context.run_untrusted
    observations = []
    def recorded(*args, **kwargs):
        value = dispatch(*args, **kwargs)
        observations.append((value.returncode, value.stderr))
        return value
    monkeypatch.setattr(context, "run_untrusted", recorded)
    result = parse_captured_python(
        "import deliberately_nonexistent_target_module\ndef work():\n    raise ValueError()\n",
        scratch_parent=tmp_path,
    )
    if result.losses == ("parser-sandbox-unavailable",):
        pytest.skip("Strict native sandbox unavailable; confinement remains unqualified")
    assert result.losses == (), observations
    assert result.semantic_authority and result.syntax_complete
    assert result.definitions[0]["name"] == "work"
    assert result.raises[0]["exception"] == "ValueError"
    assert list(tmp_path.iterdir()) == []
