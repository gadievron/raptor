"""Identity-verified stop-signal delivery for sandboxed AFL instances.

The campaign-stop path recovers afl-fuzz's host pid by scanning /proc
cmdlines. A cmdline match alone must never be a kill credential: the
pid can be recycled between scan and signal, and argv is
attacker-choosable by target code running inside our own sandbox.
These tests drive the scan against a fabricated /proc tree (the
``_PROC_ROOT`` module binding) and assert that signals are delivered
only to a pinned (pidfd, or pid+starttime re-verified) incarnation.
No real process is ever signalled: ``os.kill`` / ``pidfd_send_signal``
are patched on the module's private stdlib bindings.
"""

import os
import signal
from pathlib import Path

import pytest

from core.testing.module_bindings import patch_module_attribute
from packages.fuzzing import afl_runner as mod


def _plant_proc_entry(
    proc_root: Path, pid: int, argv: list[str], starttime: str,
) -> None:
    """Fabricate /proc/<pid>/{cmdline,stat} for the scan to read."""
    pid_dir = proc_root / str(pid)
    pid_dir.mkdir(parents=True, exist_ok=True)
    (pid_dir / "cmdline").write_bytes(
        b"\0".join(a.encode() for a in argv) + b"\0",
    )
    comm = (Path(argv[0]).name if argv else "x")[:15]
    # Stat fields 3.. after the ") " separator; field 22 is starttime.
    tail = (
        ["S", "1", str(pid), str(pid), "0", "-1", "4194304"]
        + ["0"] * 12          # fields 10..21
        + [starttime]         # field 22
        + ["0"] * 10
    )
    (pid_dir / "stat").write_text(
        f"{pid} ({comm}) " + " ".join(tail) + "\n", encoding="utf-8",
    )


@pytest.fixture
def fake_proc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    # Non-pid entries the real /proc always carries must be skipped.
    (proc_root / "self").mkdir()
    (proc_root / "uptime").write_text("1 1\n", encoding="utf-8")
    monkeypatch.setattr(mod, "_PROC_ROOT", proc_root)
    return proc_root


def _instance(tmp_path: Path, name: str = "main") -> "mod._SandboxedAFLInstance":
    out_dir = tmp_path / "out"
    out_dir.mkdir(exist_ok=True)
    return mod._SandboxedAFLInstance(
        name=name,
        cmd=["afl-fuzz"],
        env={},
        stdout_path=out_dir / "o.log",
        stderr_path=out_dir / "e.log",
        output_dir=out_dir,
        readable_paths=[],
        timeout_s=5,
    )


def _matching_argv(inst: "mod._SandboxedAFLInstance") -> list[str]:
    return [
        "/usr/bin/afl-fuzz", "-i", "corpus", "-o", str(inst.output_dir),
        "-M", inst.name, "--", "/bin/target",
    ]


class TestProcStarttime:
    def test_parses_field_22_past_hostile_comm(self, fake_proc, tmp_path):
        # comm is attacker-arbitrary: spaces and ')' inside must not
        # shift the field index.
        pid_dir = fake_proc / "77"
        pid_dir.mkdir()
        tail = (
            ["S", "1", "77", "77", "0", "-1", "4194304"]
            + ["0"] * 12 + ["123456"] + ["0"] * 10
        )
        (pid_dir / "stat").write_text(
            "77 (a) evil) name) " + " ".join(tail) + "\n", encoding="utf-8",
        )
        assert mod._proc_starttime(77) == "123456"

    def test_missing_entry_reads_as_none(self, fake_proc):
        assert mod._proc_starttime(999999) is None


class TestHostPidHandle:
    def test_nominates_and_pins_matching_instance(
        self, fake_proc, tmp_path, monkeypatch,
    ):
        inst = _instance(tmp_path)
        _plant_proc_entry(fake_proc, 4242, _matching_argv(inst), "7777")
        # Force the no-pidfd fallback so the pinned identity is the
        # (pid, starttime) pair.
        monkeypatch.setattr(
            mod._SandboxedAFLInstance, "_open_pidfd",
            staticmethod(lambda _pid: None),
        )
        assert inst._host_pid_handle() == (4242, None, "7777")

    def test_skips_pid_one_even_with_matching_cmdline(
        self, fake_proc, tmp_path, monkeypatch,
    ):
        # Kill doctrine: pid <= 1 is never a signal target, whatever
        # the (spoofable) cmdline claims.
        inst = _instance(tmp_path)
        _plant_proc_entry(fake_proc, 1, _matching_argv(inst), "7777")
        monkeypatch.setattr(
            mod._SandboxedAFLInstance, "_open_pidfd",
            staticmethod(lambda _pid: None),
        )
        assert inst._host_pid_handle() is None

    def test_ignores_other_instances_and_foreign_processes(
        self, fake_proc, tmp_path, monkeypatch,
    ):
        inst = _instance(tmp_path, name="secondary1")
        other = _matching_argv(inst)
        other[other.index("secondary1")] = "secondary2"
        _plant_proc_entry(fake_proc, 300, other, "1")
        _plant_proc_entry(fake_proc, 301, ["/bin/sleep", "100"], "2")
        monkeypatch.setattr(
            mod._SandboxedAFLInstance, "_open_pidfd",
            staticmethod(lambda _pid: None),
        )
        assert inst._host_pid_handle() is None

    def test_pid_recycled_during_pin_is_rejected_and_pidfd_closed(
        self, fake_proc, tmp_path, monkeypatch,
    ):
        # starttime changes between the pin read and the post-pin
        # re-verification: the candidate was recycled mid-nomination.
        inst = _instance(tmp_path)
        _plant_proc_entry(fake_proc, 4242, _matching_argv(inst), "7777")
        reads = iter(["7777", "8888"])
        monkeypatch.setattr(
            mod, "_proc_starttime", lambda _pid: next(reads, "8888"),
        )
        pinned_fd = os.open(os.devnull, os.O_RDONLY)
        monkeypatch.setattr(
            mod._SandboxedAFLInstance, "_open_pidfd",
            staticmethod(lambda _pid: pinned_fd),
        )
        assert inst._host_pid_handle() is None
        # The abandoned pin must not leak its fd.
        with pytest.raises(OSError):
            os.fstat(pinned_fd)


class TestSignalVerified:
    def test_fallback_kills_verified_identity_once(
        self, fake_proc, tmp_path, monkeypatch,
    ):
        inst = _instance(tmp_path)
        _plant_proc_entry(fake_proc, 4242, _matching_argv(inst), "7777")
        kills: list[tuple[int, int]] = []
        patch_module_attribute(
            monkeypatch, mod, "os", "kill",
            lambda pid, sig: kills.append((pid, sig)),
        )
        assert inst._signal_verified(4242, None, "7777", signal.SIGTERM)
        assert kills == [(4242, signal.SIGTERM)]

    def test_fallback_refuses_recycled_pid_same_argv(
        self, fake_proc, tmp_path, monkeypatch,
    ):
        # Same (spoofed) argv but a different starttime: a stranger
        # inherited the pid. Pre-fix this was killed on cmdline alone.
        inst = _instance(tmp_path)
        _plant_proc_entry(fake_proc, 4242, _matching_argv(inst), "9999")
        kills: list[tuple[int, int]] = []
        patch_module_attribute(
            monkeypatch, mod, "os", "kill",
            lambda pid, sig: kills.append((pid, sig)),
        )
        assert not inst._signal_verified(4242, None, "7777", signal.SIGTERM)
        assert kills == []

    def test_fallback_refuses_when_cmdline_no_longer_matches(
        self, fake_proc, tmp_path, monkeypatch,
    ):
        inst = _instance(tmp_path)
        # starttime read would match, but the process at the pid is now
        # something else entirely.
        _plant_proc_entry(fake_proc, 4242, ["/bin/sleep", "100"], "7777")
        kills: list[tuple[int, int]] = []
        patch_module_attribute(
            monkeypatch, mod, "os", "kill",
            lambda pid, sig: kills.append((pid, sig)),
        )
        assert not inst._signal_verified(4242, None, "7777", signal.SIGTERM)
        assert kills == []

    def test_pidfd_path_signals_the_fd_never_the_pid(
        self, tmp_path, monkeypatch,
    ):
        inst = _instance(tmp_path)
        pinned_fd = os.open(os.devnull, os.O_RDONLY)
        try:
            sent: list[tuple[int, int]] = []
            patch_module_attribute(
                monkeypatch, mod, "signal", "pidfd_send_signal",
                lambda fd, sig: sent.append((fd, sig)), raising=False,
            )

            def _kill_tripwire(*_a: object, **_k: object) -> None:
                raise AssertionError(
                    "os.kill must never run on the pidfd path",
                )

            patch_module_attribute(
                monkeypatch, mod, "os", "kill", _kill_tripwire,
            )
            assert inst._signal_verified(
                4242, pinned_fd, "7777", signal.SIGTERM,
            )
            assert sent == [(pinned_fd, signal.SIGTERM)]
        finally:
            os.close(pinned_fd)

    def test_pidfd_send_failure_reports_unsignalled(
        self, tmp_path, monkeypatch,
    ):
        inst = _instance(tmp_path)

        def _raise(_fd: int, _sig: int) -> None:
            raise ProcessLookupError  # pinned incarnation already gone

        patch_module_attribute(
            monkeypatch, mod, "signal", "pidfd_send_signal", _raise,
            raising=False,
        )
        assert not inst._signal_verified(4242, 7, "7777", signal.SIGTERM)


class _FakeThread:
    """Supervising-thread stand-in: alive until first join."""

    def __init__(self) -> None:
        self._alive = True
        self.joins: list[float | None] = []

    def is_alive(self) -> bool:
        return self._alive

    def join(self, timeout: float | None = None) -> None:
        self.joins.append(timeout)
        self._alive = False


class TestRequestStop:
    def test_signals_pinned_handle_once_and_closes_pidfd(
        self, tmp_path, monkeypatch,
    ):
        inst = _instance(tmp_path)
        pinned_fd = os.open(os.devnull, os.O_RDONLY)
        sent: list[tuple[int, int]] = []
        patch_module_attribute(
            monkeypatch, mod, "signal", "pidfd_send_signal",
            lambda fd, sig: sent.append((fd, sig)), raising=False,
        )

        def _kill_tripwire(*_a: object, **_k: object) -> None:
            raise AssertionError("os.kill must never run on the pidfd path")

        patch_module_attribute(monkeypatch, mod, "os", "kill", _kill_tripwire)
        monkeypatch.setattr(
            mod._SandboxedAFLInstance, "_host_pid_handle",
            lambda _self: (4242, pinned_fd, "7777"),
        )
        inst._thread = _FakeThread()  # type: ignore[assignment]

        inst.request_stop()

        assert sent == [(pinned_fd, signal.SIGTERM)]
        with pytest.raises(OSError):
            os.fstat(pinned_fd)

    def test_no_candidate_still_waits_without_signalling(
        self, tmp_path, monkeypatch,
    ):
        inst = _instance(tmp_path)

        def _kill_tripwire(*_a: object, **_k: object) -> None:
            raise AssertionError("no verified handle — nothing may be killed")

        patch_module_attribute(monkeypatch, mod, "os", "kill", _kill_tripwire)
        monkeypatch.setattr(
            mod._SandboxedAFLInstance, "_host_pid_handle",
            lambda _self: None,
        )
        fake = _FakeThread()
        inst._thread = fake  # type: ignore[assignment]

        inst.request_stop()

        assert fake.joins  # still waited for the supervising thread
