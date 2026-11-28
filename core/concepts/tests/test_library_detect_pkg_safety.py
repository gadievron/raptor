"""Package-manager queries in library_detect run on hardened inputs.

Two boundaries:

* ``_run_quiet`` spawns dpkg/rpm/pacman/apk with a sanitised
  environment (``RaptorConfig.get_safe_env``) — the queries are driven
  by headers harvested from the scanned repo, so the child must not
  inherit config-redirecting variables from the operator's shell.
* Package names parsed out of one tool's stdout are daisy-chained into
  the next tool's argv and into filesystem glob patterns, so they pass
  a conservative charset gate first — option-shaped, glob-carrying, or
  shell-metacharacter names are discarded, never forwarded.
"""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from core.concepts import library_detect
from core.concepts.library_detect import (
    _AptResolver,
    _DnfResolver,
    _run_quiet,
    _safe_pkg_name,
)


class TestSafeEnv:
    def test_run_quiet_passes_sanitised_env(self, monkeypatch):
        captured: dict = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured.update(kwargs)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setenv("APT_CONFIG", "/dev/shm/evil-apt.conf")
        monkeypatch.setenv("RPM_CONFIGDIR", "/dev/shm/evil-rpm")
        monkeypatch.setattr(subprocess, "run", fake_run)
        assert _run_quiet(["dpkg", "-S", "/usr/include/x.h"]) is not None
        env = captured["env"]
        # Allowlist-filtered: tool-config redirectors are gone, PATH stays.
        assert "APT_CONFIG" not in env
        assert "RPM_CONFIGDIR" not in env
        assert "PATH" in env


class TestPkgNameGate:
    @pytest.mark.parametrize("name", [
        "glibc", "libc6", "libstdc++6", "g++-12", "zlib1g-dev",
        "python3.12", "openssl_fips",
    ])
    def test_real_package_names_pass(self, name):
        assert _safe_pkg_name(name) == name

    @pytest.mark.parametrize("name", [
        "", "   ", "-oops", "--define=%{_x}", "a b", "a/b", "a*b",
        "a;b", "$(id)", "`id`", "a\nb", "a\x1b[2Jb", "../glibc",
    ])
    def test_hostile_names_discarded(self, name):
        assert _safe_pkg_name(name) is None


def _scripted_run_quiet(script: dict[str, str], calls: list[list[str]]):
    """Fake _run_quiet keyed on argv[0]; records every invocation."""
    def fake(cmd, *, timeout: int = 10):
        calls.append(cmd)
        stdout = script.get(cmd[0])
        if stdout is None:
            raise AssertionError(f"unexpected tool call: {cmd}")
        return SimpleNamespace(returncode=0, stdout=stdout, stderr="")
    return fake


class TestAptDaisyChain:
    def test_clean_chain_resolves_source_package(self, monkeypatch):
        calls: list[list[str]] = []
        monkeypatch.setattr(
            library_detect, "_run_quiet",
            _scripted_run_quiet(
                {"dpkg": "libc6-dev:amd64: /usr/include/resolv.h\n",
                 "dpkg-query": "glibc"},
                calls,
            ),
        )
        assert _AptResolver().header_to_source_package("resolv.h") == "glibc"
        assert calls[1][-1] == "libc6-dev"

    def test_option_shaped_binary_pkg_never_reaches_dpkg_query(
            self, monkeypatch):
        calls: list[list[str]] = []
        monkeypatch.setattr(
            library_detect, "_run_quiet",
            _scripted_run_quiet(
                {"dpkg": "--force-all evil: /usr/include/resolv.h\n"},
                calls,
            ),
        )
        assert _AptResolver().header_to_source_package("resolv.h") is None
        assert [c[0] for c in calls] == ["dpkg"]

    def test_hostile_source_pkg_discarded(self, monkeypatch):
        calls: list[list[str]] = []
        monkeypatch.setattr(
            library_detect, "_run_quiet",
            _scripted_run_quiet(
                {"dpkg": "libc6:amd64: /usr/include/resolv.h\n",
                 "dpkg-query": "../$(touch /tmp/pwn)"},
                calls,
            ),
        )
        assert _AptResolver().header_to_source_package("resolv.h") is None


class TestRpmDaisyChain:
    def test_option_shaped_binary_pkg_never_reaches_rpm_q(self, monkeypatch):
        calls: list[list[str]] = []

        def fake(cmd, *, timeout: int = 10):
            calls.append(cmd)
            if cmd[:2] == ["rpm", "-qf"]:
                return SimpleNamespace(
                    returncode=0, stdout="--pipe=id\n", stderr="")
            raise AssertionError(f"unexpected tool call: {cmd}")

        monkeypatch.setattr(library_detect, "_run_quiet", fake)
        assert _DnfResolver().header_to_source_package("resolv.h") is None
        assert len(calls) == 1

    def test_clean_chain_resolves_and_gates_srpm_name(self, monkeypatch):
        def fake(cmd, *, timeout: int = 10):
            if cmd[:2] == ["rpm", "-qf"]:
                return SimpleNamespace(
                    returncode=0, stdout="glibc-devel-2.38-16.fc40.x86_64",
                    stderr="")
            return SimpleNamespace(
                returncode=0, stdout="glibc-2.38-16.fc40.src.rpm", stderr="")

        monkeypatch.setattr(library_detect, "_run_quiet", fake)
        # "glibc-2.38-16.fc40.src.rpm" → "glibc"
        assert _DnfResolver().header_to_source_package("resolv.h") == "glibc"
