"""Real owned parser dispatch; unavailable native floors are not proof."""
import json
from pathlib import Path
import sys
import pytest
from core.inventory.python_parse_worker import parse_captured_python


@pytest.mark.fresh_process  # Launches a guarded child, which seals this process.
@pytest.mark.linux_native
def test_owned_parser_executes_with_enforced_limits_without_target_import(tmp_path, monkeypatch):
    if not sys.platform.startswith("linux"):
        pytest.skip("Hard address-space enforcement requires the admitted Linux backend")
    from core.inventory import _python_parse_child as child
    from core.sandbox import capture_truncated, context, is_synthetic, python_runtime_tool_paths, summary, tiers
    from core.sandbox.profiles import PROFILES
    dispatch = context.run_untrusted
    observations = []
    def recorded(*args, **kwargs):
        resolved_floor = context.resolve_untrusted_floor()
        value = dispatch(*args, **kwargs)
        assert type(value.sandbox_info) is dict
        info: dict[str, object] = dict(value.sandbox_info)
        observed = {key: item for key, item in kwargs.items() if key != "env"}
        observations.append((args, observed, value, info, resolved_floor,
                             summary.get_run_posture(Path(kwargs["output"])),
                             PROFILES[kwargs["profile"]]["block_network"]))
        return value
    monkeypatch.setattr(context, "run_untrusted", recorded)
    result = parse_captured_python(
        "import deliberately_nonexistent_target_module\ndef work():\n    raise ValueError()\n",
        scratch_parent=tmp_path,
    )
    if result.losses == ("parser-sandbox-unavailable",):
        pytest.skip("Strict native sandbox unavailable; confinement remains unqualified")
    assert result.losses == (), observations
    assert len(observations) == 1
    args, kwargs, completed, info, resolved_floor, posture, network_block_requested = observations[0]
    entry = Path(child.__file__).resolve()
    assert args == ([str(Path(sys.executable).resolve()), "-I", "-B", str(entry)],)
    assert kwargs["profile"] == "strict"
    assert kwargs["caller_label"] == "python_parse_worker"
    assert kwargs["restrict_reads"] is True and kwargs["fake_home"] is True
    assert kwargs["tool_paths"] == [
        str(entry), str(entry.parent.parent), *python_runtime_tool_paths(),
    ]
    assert kwargs["cwd"] == kwargs["output"]
    assert Path(kwargs["output"]).parent == tmp_path
    assert kwargs["capture_output"] is True and kwargs["text"] is False
    assert kwargs["timeout"] == 6 and kwargs["max_capture_bytes"] == child.MAX_REPLY_BYTES
    assert kwargs["limits"] == {
        "cpu_seconds": 4, "memory_mb": 512,
        "nproc": 4, "max_file_mb": 1,
    }
    assert child.MAX_CPU_SECONDS == 4 and child.MAX_ADDRESS_SPACE_BYTES == 512 * 1024 * 1024
    assert "deliberately_nonexistent_target_module" in json.loads(kwargs["input"])["source"]
    assert completed.returncode == 0
    assert not is_synthetic(completed) and not any(capture_truncated(completed))
    assert type(info["containment_tier"]) is str and type(info["containment_floor"]) is str
    delivered = tiers.label_tier(info["containment_tier"])
    floor = tiers.label_tier(info["containment_floor"])
    assert (floor, info["floor_source"]) == resolved_floor
    assert delivered >= floor >= tiers.untrusted_default_floor()
    assert delivered == tiers.ContainmentTier.MOUNT_NS
    assert info["mount_ns_active"] is True and info["restrict_reads"] is True
    assert not info.get("rlimit_degraded", [])
    assert not info.get("netns_inherited", False)
    assert not info.get("degraded_net_deny", False)
    assert posture is not None
    assert posture["mount_ns_active"] is True and posture["restrict_reads"] is True
    # These are requested network-policy observations, not a socket-denial
    # experiment or independent proof of packet/egress denial.
    assert network_block_requested is True and posture["block_network"] is True
    assert result.semantic_authority and result.syntax_complete
    assert result.definitions[0]["name"] == "work"
    assert result.raises[0]["exception"] == "ValueError"
    assert list(tmp_path.iterdir()) == []
