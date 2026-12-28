"""An installed gdb that answers slowly is not a missing gdb."""

from types import SimpleNamespace

import pytest

from core.run.toolprobe import ToolInfo
from packages.binary_analysis import crash_analyser


@pytest.fixture
def detect(tmp_path, monkeypatch):
    monkeypatch.setattr(crash_analyser.platform, "system", lambda: "Linux")
    monkeypatch.setattr(crash_analyser, "_inspect_binary",
                        lambda *_args, **_kwargs: SimpleNamespace(stdout="ELF 64-bit"))
    analyser = crash_analyser.CrashAnalyser.__new__(crash_analyser.CrashAnalyser)
    analyser.binary = tmp_path / "t"

    def run(probe):
        monkeypatch.setattr(crash_analyser, "probe", probe)
        return analyser._detect_debugger()
    return run


def test_a_busy_machine_gets_time_to_answer(detect):
    def slow(name, timeout):  # Answers after ten seconds.
        return ToolInfo(name=name, path="/usr/bin/gdb", returncode=0 if timeout > 10 else None)
    assert detect(slow) == "gdb"


def test_a_failed_check_is_not_reported_as_missing(detect):
    with pytest.raises(RuntimeError, match="gdb is installed .*/usr/bin/gdb"):
        detect(lambda name, timeout: ToolInfo(name=name, path="/usr/bin/gdb"))
    with pytest.raises(RuntimeError, match="No suitable debugger found"):
        detect(lambda name, timeout: None)
