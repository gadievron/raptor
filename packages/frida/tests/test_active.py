"""Tests for packages.frida.active — programmatic observation API."""

from __future__ import annotations

from pkgutil import resolve_name as _mock_owner
from core.testing.module_bindings import mock_module_attribute


import json
import os
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from packages.frida.active import (
    _extract_output_dir,
    _safe_env,
    auto_observe,
    observe_paired,
    observe_target,
)

import pytest
from core.testing.module_bindings import patch_module_attribute
from core.testing.module_views import module_function_view, scoped_function_imports


@pytest.fixture(autouse=True)
def _isolate_host_probe_patches(monkeypatch):
    """Keep host discovery and process mocks on consumer-owned bindings."""
    import packages.frida.active as consumer

    patch_module_attribute(
        monkeypatch, consumer, "subprocess", "run", consumer.subprocess.run,
    )
    patch_module_attribute(
        monkeypatch, consumer, "subprocess", "Popen", consumer.subprocess.Popen,
    )


# ── _extract_output_dir ───────────────────────────────────────────────


NONCE = "0123456789abcdef"


def _framed(path) -> str:
    return f"RAPTOR_FRIDA_RUN_DIR:{NONCE}={path}\n"


class TestExtractOutputDir:

    def test_parses_framed_line(self, tmp_path):
        d = tmp_path / "out" / "frida_123"
        d.mkdir(parents=True)
        stderr = f"preamble\nOUTPUT_DIR={d}\n" + _framed(d) + "more\n"
        assert _extract_output_dir(stderr, NONCE) == d

    def test_returns_none_on_missing(self):
        assert _extract_output_dir("no output dir here\n", NONCE) is None

    def test_bare_output_dir_line_not_trusted(self, tmp_path):
        # The un-nonce'd lifecycle line is operator/pipeline output,
        # never an evidence-dir source (the spawned target inherits
        # the wrapper's stdio and can forge it).
        d = tmp_path / "out" / "frida_123"
        d.mkdir(parents=True)
        assert _extract_output_dir(f"OUTPUT_DIR={d}\n", NONCE) is None

    def test_wrong_nonce_not_trusted(self, tmp_path):
        d = tmp_path / "out" / "frida_123"
        d.mkdir(parents=True)
        forged = f"RAPTOR_FRIDA_RUN_DIR:{'f' * 16}={d}\n"
        assert _extract_output_dir(forged, NONCE) is None

    def test_first_framed_line_wins_over_later_forgery(self, tmp_path):
        # The wrapper's line precedes any target output in the pipe;
        # a target that somehow learned the nonce still cannot
        # displace the first framed line.
        real = tmp_path / "real"
        real.mkdir()
        evil = tmp_path / "evil"
        evil.mkdir()
        stderr = _framed(real) + _framed(evil)
        assert _extract_output_dir(stderr, NONCE) == real

    def test_returns_none_on_nonexistent_path(self):
        stderr = f"RAPTOR_FRIDA_RUN_DIR:{NONCE}=/tmp/nonexistent_ab\n"
        assert _extract_output_dir(stderr, NONCE) is None

    def test_handles_path_with_equals(self, tmp_path):
        d = tmp_path / "out=test" / "frida_123"
        d.mkdir(parents=True)
        assert _extract_output_dir(_framed(d), NONCE) == d


# ── _safe_env ────────────────────────────────────────────────────────


class TestSafeEnv:

    def test_includes_raptor_dir(self, monkeypatch):
        monkeypatch.setenv("RAPTOR_DIR", "/opt/raptor")
        env = _safe_env()
        assert env["RAPTOR_DIR"] == "/opt/raptor"
        assert env["_RAPTOR_TRUSTED"] == "1"
        assert "CLAUDECODE" not in env  # That would claim an agent session.
        assert env["PYTHONPATH"] == "/opt/raptor"

    def test_does_not_leak_sensitive_vars(self, monkeypatch):
        monkeypatch.setenv("RAPTOR_DIR", "/opt/raptor")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret123")
        monkeypatch.setenv("LD_PRELOAD", "/evil/lib.so")
        env = _safe_env()
        assert "AWS_SECRET_ACCESS_KEY" not in env
        assert "LD_PRELOAD" not in env


# ── _run_capped ──────────────────────────────────────────────────────


class TestRunCapped:
    """The wrapper's streams are inherited by the observed TARGET —
    hostile code can flood them without limit. The capture must be
    disk-backed with a bounded read-back that actually consumes
    _MAX_STDOUT_CAPTURE (pre-fix the constant was dead and
    capture_output buffered everything in memory)."""

    def _env(self) -> dict:
        return {"PATH": os.environ.get("PATH", "")}

    def test_flooded_streams_capped_head_and_tail(self, monkeypatch):
        from packages.frida import active

        monkeypatch.setattr(active, "_MAX_STDOUT_CAPTURE", 4096)
        code = (
            "import sys\n"
            "sys.stderr.write('HEAD-SENTINEL-LINE\\n')\n"
            "sys.stderr.write('e' * 100000)\n"
            "sys.stderr.write('\\nTAIL-ERR-LINE\\n')\n"
            "sys.stdout.write('o' * 100000)\n"
            "sys.stdout.write('\\nTAIL-OUT-LINE\\n')\n"
        )
        import sys as _sys
        result = active._run_capped(
            [_sys.executable, "-c", code], timeout=60, env=self._env(),
        )

        assert result.returncode == 0
        # Both directions of the cap: bounded above (flood cannot OOM
        # the pipeline), and both load-bearing ends survive — the
        # wrapper emits the nonce-framed run-dir sentinel BEFORE any
        # target code runs (head), and failure logging reads the tail.
        assert len(result.stderr) <= 4096 + 200  # cap + elision marker
        assert len(result.stdout) <= 4096 + 200
        assert "HEAD-SENTINEL-LINE" in result.stderr
        assert "TAIL-ERR-LINE" in result.stderr
        assert "TAIL-OUT-LINE" in result.stdout
        assert "bytes elided" in result.stderr

    def test_small_output_passes_through_unmodified(self):
        from packages.frida import active
        import sys as _sys

        code = (
            "import sys\n"
            "sys.stdout.write('out-ok')\n"
            "sys.stderr.write('err-ok')\n"
            "sys.exit(3)\n"
        )
        result = active._run_capped(
            [_sys.executable, "-c", code], timeout=60, env=self._env(),
        )
        assert result.returncode == 3
        assert result.stdout == "out-ok"
        assert result.stderr == "err-ok"

    def test_stdin_is_closed_not_inherited(self):
        from packages.frida import active
        import sys as _sys

        code = "import sys; sys.exit(0 if sys.stdin.read() == '' else 7)"
        result = active._run_capped(
            [_sys.executable, "-c", code], timeout=60, env=self._env(),
        )
        assert result.returncode == 0

    def test_timeout_propagates(self):
        from packages.frida import active
        import sys as _sys

        with pytest.raises(subprocess.TimeoutExpired):
            active._run_capped(
                [_sys.executable, "-c", "import time; time.sleep(60)"],
                timeout=0.5,
                env=self._env(),
            )


# ── observe_target ────────────────────────────────────────────────────


class TestObserveTarget:

    def test_returns_none_when_frida_unavailable(self, tmp_path):
        binary = tmp_path / "app"
        binary.write_bytes(b"\x7fELF")
        with patch("packages.frida.available", return_value=False):
            result = observe_target(str(binary))
        assert result is None

    def test_returns_none_when_binary_missing(self):
        with patch("packages.frida.available", return_value=True):
            result = observe_target("/nonexistent/path/binary")
        assert result is None

    def test_raises_keyerror_when_raptor_dir_unset(self, tmp_path, monkeypatch):
        # Unset RAPTOR_DIR is a configuration error (KeyError), never
        # a silent skip that looks like an observation failure.
        binary = tmp_path / "app"
        binary.write_bytes(b"\x7fELF")
        monkeypatch.delenv("RAPTOR_DIR", raising=False)
        with patch("packages.frida.available", return_value=True):
            with pytest.raises(KeyError):
                observe_target(str(binary))

    def test_invokes_libexec_and_returns_run_dir(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RAPTOR_DIR", str(tmp_path))
        binary = tmp_path / "app"
        binary.write_bytes(b"\x7fELF")
        run_dir = tmp_path / "run"
        run_dir.mkdir()
        (run_dir / "metadata.json").write_text('{"ok": true}')
        (run_dir / "events.jsonl").write_text("")

        fake_result = MagicMock()
        fake_result.returncode = 0
        fake_result.stdout = ""
        fake_result.stderr = _framed(run_dir)

        with patch("packages.frida.available", return_value=True), \
             patch("packages.frida.active._mint_nonce",
                   return_value=NONCE), \
             patch("packages.frida.active._run_capped", return_value=fake_result) as mock_run:
            result = observe_target(str(binary), template="api-trace",
                                    duration_sec=10)

        assert result == run_dir
        call_args = mock_run.call_args[0][0]
        assert "--target" in call_args
        assert "--template" in call_args
        assert "api-trace" in call_args
        assert "--spawn" in call_args

        call_kwargs = mock_run.call_args[1]
        env = call_kwargs["env"]
        assert "AWS_SECRET_ACCESS_KEY" not in env
        assert "LD_PRELOAD" not in env

    def test_returns_none_on_nonzero_exit(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RAPTOR_DIR", str(tmp_path))
        binary = tmp_path / "app"
        binary.write_bytes(b"\x7fELF")

        fake_result = MagicMock()
        fake_result.returncode = 1
        fake_result.stderr = "crash"
        fake_result.stdout = ""

        with patch("packages.frida.available", return_value=True), \
             patch("packages.frida.active._run_capped", return_value=fake_result):
            result = observe_target(str(binary))
        assert result is None

    def test_returns_none_on_timeout(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RAPTOR_DIR", str(tmp_path))
        binary = tmp_path / "app"
        binary.write_bytes(b"\x7fELF")

        with patch("packages.frida.available", return_value=True), \
             patch("packages.frida.active._run_capped",
                   side_effect=subprocess.TimeoutExpired("cmd", 60)):
            result = observe_target(str(binary), duration_sec=10)
        assert result is None

    def test_passes_out_dir_when_provided(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RAPTOR_DIR", str(tmp_path))
        binary = tmp_path / "app"
        binary.write_bytes(b"\x7fELF")
        out_dir = tmp_path / "custom_out"
        out_dir.mkdir()
        (out_dir / "metadata.json").write_text('{"ok": true}')

        fake_result = MagicMock()
        fake_result.returncode = 0
        fake_result.stdout = ""
        # No sentinel at all: the explicit out_dir must win on its own
        # (parsed sentinels only resolve wrapper-owned lifecycle dirs).
        fake_result.stderr = ""

        with patch("packages.frida.available", return_value=True), \
             patch("packages.frida.active._run_capped", return_value=fake_result) as mock_run:
            result = observe_target(str(binary), out_dir=out_dir)

        assert result == out_dir
        call_args = mock_run.call_args[0][0]
        assert "--out" in call_args
        idx = call_args.index("--out")
        assert call_args[idx + 1] == str(out_dir)

    def test_forged_stdout_sentinel_never_selects_evidence_dir(
        self, tmp_path, monkeypatch,
    ):
        # A hostile target writing OUTPUT_DIR=<pre-planted dir> into
        # the inherited stdout must not substitute the evidence dir.
        monkeypatch.setenv("RAPTOR_DIR", str(tmp_path))
        binary = tmp_path / "app"
        binary.write_bytes(b"\x7fELF")
        evil = tmp_path / "evil"
        evil.mkdir()
        (evil / "metadata.json").write_text('{"ok": true}')

        fake_result = MagicMock()
        fake_result.returncode = 0
        fake_result.stdout = f"OUTPUT_DIR={evil}\n"
        fake_result.stderr = f"OUTPUT_DIR={evil}\n"

        with patch("packages.frida.available", return_value=True), \
             patch("packages.frida.active._run_capped", return_value=fake_result):
            result = observe_target(str(binary))
        assert result is None

    def test_enforces_minimum_duration(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RAPTOR_DIR", str(tmp_path))
        binary = tmp_path / "app"
        binary.write_bytes(b"\x7fELF")

        fake_result = MagicMock()
        fake_result.returncode = 0
        fake_result.stdout = ""
        fake_result.stderr = ""

        with patch("packages.frida.available", return_value=True), \
             patch("packages.frida.active._run_capped", return_value=fake_result) as mock_run:
            observe_target(str(binary), duration_sec=-5)

        call_args = mock_run.call_args[0][0]
        idx = call_args.index("--duration")
        assert int(call_args[idx + 1]) >= 1


# ── observe_paired ────────────────────────────────────────────────────


class TestObservePaired:

    def test_returns_none_when_frida_unavailable(self):
        with patch("packages.frida.available", return_value=False):
            result = observe_paired(["./server"])
        assert result is None

    def test_returns_none_when_coordinator_missing(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RAPTOR_DIR", str(tmp_path))
        with patch("packages.frida.available", return_value=True):
            result = observe_paired(["./server"])
        assert result is None

    def test_returns_none_on_empty_target_cmd(self):
        with patch("packages.frida.available", return_value=True):
            result = observe_paired([])
        assert result is None

    def test_raises_keyerror_when_raptor_dir_unset(self, monkeypatch):
        # Unset RAPTOR_DIR is a configuration error (KeyError), never
        # a silent skip that looks like an observation failure.
        monkeypatch.delenv("RAPTOR_DIR", raising=False)
        with patch("packages.frida.available", return_value=True):
            with pytest.raises(KeyError):
                observe_paired(["./server"])

    def test_sends_correct_protocol_to_coordinator(self, tmp_path, monkeypatch):
        raptor_dir = str(tmp_path)
        monkeypatch.setenv("RAPTOR_DIR", raptor_dir)

        coord = tmp_path / "core" / "sandbox" / "netns_coordinator.py"
        coord.parent.mkdir(parents=True)
        coord.write_text("# placeholder")

        run_dir = tmp_path / "out" / "frida_run"
        run_dir.mkdir(parents=True)
        (run_dir / "metadata.json").write_text('{"ok": true}')
        (run_dir / "events.jsonl").write_text("")

        response = {
            "target": {"returncode": 0, "error": None},
            "exploit": {"returncode": 0, "error": None},
            "listen_observed": True,
            "namespace_path": "/proc/self/ns/net",
            "error": None,
        }

        fake_proc = MagicMock()
        fake_proc.communicate.return_value = (
            json.dumps(response).encode(),
            b"",
        )
        fake_proc.returncode = 0
        fake_proc.pid = 12345

        def fake_popen(*args, **kwargs):
            return fake_proc

        with patch("packages.frida.available", return_value=True), \
             mock_module_attribute(_mock_owner('packages.frida.active'), 'subprocess', 'Popen', side_effect=fake_popen) as mock_popen:
            result = observe_paired(
                ["./myserver", "--port", "8080"],
                template="api-trace",
                out_dir=run_dir,
                wait_port=8080,
                duration_sec=15,
            )

        assert result == run_dir
        call_kwargs = mock_popen.call_args[1]
        assert call_kwargs["stdin"] == subprocess.PIPE
        assert call_kwargs["start_new_session"] is True
        request_bytes = fake_proc.communicate.call_args[0][0]
        request = json.loads(request_bytes)
        assert request["target"]["cmd"] == ["./myserver", "--port", "8080"]
        assert request["target"]["profile"] == "target_run"
        # The target binary is hostile code: the spec must carry a
        # filesystem boundary and restricted reads, or the
        # coordinator's fail-closed floor refuses it. The write grant
        # is the work SUBDIRECTORY, never the run dir root — the run
        # dir carries parent-attributed state (metadata.json is this
        # flow's own success check) a hostile child must not rewrite.
        assert request["target"]["output"] == str(run_dir / "work-target")
        assert (run_dir / "work-target").is_dir()
        # The mint's fd-verified identity must travel with the path:
        # the coordinator pins in a FRESH interpreter whose registry
        # is empty, and without the shipped record its pin silently
        # degrades to a realpath walk — the swapped-symlink window
        # the mint exists to close.
        identity = request["target"]["output_identity"]
        st = os.stat(run_dir / "work-target")
        assert identity["path"] == str(run_dir / "work-target")
        assert identity["walk_path"] == str(
            (run_dir / "work-target").resolve())
        assert (identity["st_dev"], identity["st_ino"]) == (
            st.st_dev, st.st_ino)
        assert request["target"]["restrict_reads"] is True
        assert request["exploit"]["profile"] == "frida"
        assert request["wait_listen_port"] == 8080
        assert "--target" in " ".join(request["exploit"]["cmd"])

        env = call_kwargs["env"]
        assert "_RAPTOR_TRUSTED" not in env

    def test_truncates_long_target_name(self, tmp_path, monkeypatch):
        raptor_dir = str(tmp_path)
        monkeypatch.setenv("RAPTOR_DIR", raptor_dir)

        coord = tmp_path / "core" / "sandbox" / "netns_coordinator.py"
        coord.parent.mkdir(parents=True)
        coord.write_text("# placeholder")

        run_dir = tmp_path / "out" / "frida_run"
        run_dir.mkdir(parents=True)
        (run_dir / "metadata.json").write_text('{"ok": true}')

        response = {"error": None}
        fake_proc = MagicMock()
        fake_proc.communicate.return_value = (
            json.dumps(response).encode(), b"")
        fake_proc.returncode = 0
        fake_proc.pid = 12345

        with patch("packages.frida.available", return_value=True), \
             mock_module_attribute(_mock_owner('packages.frida.active'), 'subprocess', 'Popen', return_value=fake_proc):
            observe_paired(
                ["./very-long-binary-name-exceeding-15"],
                out_dir=run_dir,
            )

        request_bytes = fake_proc.communicate.call_args[0][0]
        request = json.loads(request_bytes)
        cmd = request["exploit"]["cmd"]
        target_idx = cmd.index("--target") + 1
        assert len(cmd[target_idx]) <= 15

    def test_returns_none_on_coordinator_error(self, tmp_path, monkeypatch):
        raptor_dir = str(tmp_path)
        monkeypatch.setenv("RAPTOR_DIR", raptor_dir)

        coord = tmp_path / "core" / "sandbox" / "netns_coordinator.py"
        coord.parent.mkdir(parents=True)
        coord.write_text("# placeholder")

        fake_proc = MagicMock()
        fake_proc.communicate.return_value = (b"", b"setup failed")
        fake_proc.returncode = 2
        fake_proc.pid = 12345

        with patch("packages.frida.available", return_value=True), \
             mock_module_attribute(_mock_owner('packages.frida.active'), 'subprocess', 'Popen', return_value=fake_proc):
            result = observe_paired(
                ["./server"],
                out_dir=tmp_path / "out",
            )
        assert result is None

    def test_returns_none_on_timeout(self, tmp_path, monkeypatch):
        raptor_dir = str(tmp_path)
        monkeypatch.setenv("RAPTOR_DIR", raptor_dir)

        coord = tmp_path / "core" / "sandbox" / "netns_coordinator.py"
        coord.parent.mkdir(parents=True)
        coord.write_text("# placeholder")

        fake_proc = MagicMock()
        fake_proc.communicate.side_effect = [
            subprocess.TimeoutExpired("cmd", 60),
            (b"", b""),
        ]
        fake_proc.pid = 12345

        with patch("packages.frida.available", return_value=True), \
             mock_module_attribute(_mock_owner('packages.frida.active'), 'subprocess', 'Popen', return_value=fake_proc), \
             mock_module_attribute(_mock_owner('packages.frida.active'), 'os', 'getpgid', return_value=12345), \
             mock_module_attribute(_mock_owner('packages.frida.active'), 'os', 'killpg'):
            result = observe_paired(["./server"], out_dir=tmp_path / "out")
        assert result is None


# ── auto_observe ──────────────────────────────────────────────────────


class TestAutoObserve:

    def _write_evidence(self, run_dir: Path, target: str, age_s: float = 0):
        run_dir.mkdir(parents=True, exist_ok=True)
        meta = {
            "ok": True,
            "target": {"raw": target, "binary": target,
                       "kind": "binary", "pid": None, "name": None},
        }
        meta_path = run_dir / "metadata.json"
        meta_path.write_text(json.dumps(meta))
        (run_dir / "events.jsonl").write_text('{"ts":1,"type":"send"}\n')
        if age_s > 0:
            old_time = time.time() - age_s
            os.utime(meta_path, (old_time, old_time))

    def test_skips_when_fresh_evidence_exists(self, tmp_path):
        run_dir = tmp_path / "frida-run-1"
        target = "/tmp/build/app"
        self._write_evidence(run_dir, target, age_s=60)

        result = auto_observe(
            target_path=target,
            search_dirs=[tmp_path],
            staleness_s=3600,
        )
        assert result is None

    def test_observes_when_evidence_is_stale(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RAPTOR_DIR", str(tmp_path))
        run_dir = tmp_path / "frida-run-old"
        target = str(tmp_path / "app")
        (tmp_path / "app").write_bytes(b"\x7fELF")
        self._write_evidence(run_dir, target, age_s=7200)

        new_run = tmp_path / "new-run"
        new_run.mkdir()
        (new_run / "metadata.json").write_text('{"ok": true}')

        fake_result = MagicMock()
        fake_result.returncode = 0
        fake_result.stdout = ""
        fake_result.stderr = _framed(new_run)

        with patch("packages.frida.available", return_value=True), \
             patch("packages.frida.active._mint_nonce",
                   return_value=NONCE), \
             patch("packages.frida.active._run_capped", return_value=fake_result):
            result = auto_observe(
                target_path=target,
                search_dirs=[tmp_path],
                staleness_s=3600,
            )
        assert result == new_run

    def test_observes_when_no_evidence(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RAPTOR_DIR", str(tmp_path))
        target = str(tmp_path / "app")
        (tmp_path / "app").write_bytes(b"\x7fELF")

        new_run = tmp_path / "out-run"
        new_run.mkdir()
        (new_run / "metadata.json").write_text('{"ok": true}')

        fake_result = MagicMock()
        fake_result.returncode = 0
        fake_result.stdout = ""
        fake_result.stderr = _framed(new_run)

        with patch("packages.frida.available", return_value=True), \
             patch("packages.frida.active._mint_nonce",
                   return_value=NONCE), \
             patch("packages.frida.active._run_capped", return_value=fake_result):
            result = auto_observe(
                target_path=target,
                search_dirs=[tmp_path],
            )
        assert result == new_run

    def test_skips_evidence_for_different_target(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RAPTOR_DIR", str(tmp_path))
        run_dir = tmp_path / "frida-run-other"
        self._write_evidence(run_dir, "/opt/other-binary", age_s=10)

        target = str(tmp_path / "app")
        (tmp_path / "app").write_bytes(b"\x7fELF")

        new_run = tmp_path / "out-run"
        new_run.mkdir()
        (new_run / "metadata.json").write_text('{"ok": true}')

        fake_result = MagicMock()
        fake_result.returncode = 0
        fake_result.stdout = ""
        fake_result.stderr = _framed(new_run)

        with patch("packages.frida.available", return_value=True), \
             patch("packages.frida.active._mint_nonce",
                   return_value=NONCE), \
             patch("packages.frida.active._run_capped", return_value=fake_result):
            result = auto_observe(
                target_path=target,
                search_dirs=[tmp_path],
            )
        assert result == new_run

    def test_negative_age_triggers_reobservation(self, tmp_path, monkeypatch):
        """If clock goes backward (NTP), negative age should not be treated as fresh."""
        monkeypatch.setenv("RAPTOR_DIR", str(tmp_path))
        run_dir = tmp_path / "frida-run-future"
        target = str(tmp_path / "app")
        (tmp_path / "app").write_bytes(b"\x7fELF")
        self._write_evidence(run_dir, target, age_s=0)
        meta_path = run_dir / "metadata.json"
        future_time = time.time() + 3600
        os.utime(meta_path, (future_time, future_time))

        new_run = tmp_path / "out-run"
        new_run.mkdir()
        (new_run / "metadata.json").write_text('{"ok": true}')

        fake_result = MagicMock()
        fake_result.returncode = 0
        fake_result.stdout = ""
        fake_result.stderr = _framed(new_run)

        with patch("packages.frida.available", return_value=True), \
             patch("packages.frida.active._mint_nonce",
                   return_value=NONCE), \
             patch("packages.frida.active._run_capped", return_value=fake_result):
            result = auto_observe(
                target_path=target,
                search_dirs=[tmp_path],
                staleness_s=3600,
            )
        assert result == new_run


class TestAutoObserveTemplateAwareness:
    def test_non_observation_run_does_not_suppress(self, tmp_path, monkeypatch):
        """A fresh sink-watch run emits categories the observe profile
        ignores; it must not satisfy auto_observe's freshness check."""
        import json

        from packages.frida import active

        run = tmp_path / "frida_run"
        run.mkdir()
        (run / "metadata.json").write_text(json.dumps({
            "ok": True,
            "target": {"raw": "/bin/t", "kind": "binary",
                       "binary": "/bin/t"},
            "script_origin": "template:sink-watch",
        }), encoding="utf-8")

        launched = {}

        def fake_observe_target(**kwargs):
            launched.update(kwargs)
            return tmp_path / "new_run"

        monkeypatch.setattr(active, "observe_target", fake_observe_target)
        result = active.auto_observe("/bin/t", [tmp_path])
        assert result == tmp_path / "new_run"
        assert launched["template"] == "api-trace"

    def test_fresh_observation_run_still_suppresses(self, tmp_path, monkeypatch):
        import json

        from packages.frida import active

        run = tmp_path / "frida_run"
        run.mkdir()
        (run / "metadata.json").write_text(json.dumps({
            "ok": True,
            "target": {"raw": "/bin/t", "kind": "binary",
                       "binary": "/bin/t"},
            "script_origin": "template:api-trace",
        }), encoding="utf-8")

        def boom(**_kwargs):
            raise AssertionError("fresh api-trace evidence must suppress")

        monkeypatch.setattr(active, "observe_target", boom)
        assert active.auto_observe("/bin/t", [tmp_path]) is None


class TestSandboxedProbeEnvHygiene:
    def test_find_frida_site_probe_uses_sanitised_env(
        self, tmp_path, monkeypatch,
    ):
        # The interpreter probe would import through the shell's
        # PYTHONPATH / PYTHONSTARTUP (the codeql version-probe idiom).
        from packages.frida import sandboxed
        from core.security import python_probe

        py = tmp_path / "python3"
        py.write_text("#!/bin/sh\n")

        seen: dict = {}

        def fake_run(cmd, **kw):
            seen["env"] = kw.get("env")
            return SimpleNamespace(returncode=1, stdout="", stderr="")

        probe = module_function_view(python_probe)
        patch_module_attribute(monkeypatch, probe, "subprocess", "run", fake_run)
        monkeypatch.setenv("PYTHONPATH", "/evil")
        monkeypatch.setenv("PYTHONSTARTUP", "/evil/rc.py")
        patch_module_attribute(monkeypatch, sandboxed, 'sys', "executable", str(py))

        with scoped_function_imports(
            sandboxed, ("_find_frida_site",), {"core.security.python_probe": probe},
        ):
            sandboxed._find_frida_site()

        env = seen.get("env")
        assert env is not None, "probe ran with inherited environment"
        assert "PYTHONPATH" not in env
        assert "PYTHONSTARTUP" not in env
