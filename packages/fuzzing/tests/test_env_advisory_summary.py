"""Standalone /fuzz names cve-env-verified environments in its summary.

Regression: a verified vulnerable container recorded by ``/cve-env
build`` served only manual operator work — the fuzz summary never
offered it as the crash-reproduction substrate.
"""

from __future__ import annotations

from pathlib import Path

from core.env.spec import EnvironmentSpec, SourceSpec
from core.env.store import save_run_spec


def _record_verified_spec(run_dir: Path, cve_id: str) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    save_run_spec(EnvironmentSpec(
        name=f"{cve_id}-replay",
        cve_id=cve_id,
        version="1.2.3",
        source=SourceSpec(kind="image",
                          image_ref="svc@sha256:" + "a" * 64),
        markers={"origin": {"tool": "cve-env", "verified": True}},
    ), run_dir)


def test_summary_names_verified_environment(tmp_path: Path, capsys) -> None:
    import raptor_fuzzing

    out = tmp_path / "fuzz_run"
    out.mkdir()
    _record_verified_spec(tmp_path / "cve_env_run", "CVE-2023-0001")

    raptor_fuzzing._surface_env_advisory(out)
    printed = capsys.readouterr().out
    assert "CVE-2023-0001" in printed
    assert "raptor-cve-env up" in printed


def test_silent_without_recorded_specs(tmp_path: Path, capsys) -> None:
    import raptor_fuzzing

    out = tmp_path / "fuzz_run"
    out.mkdir()
    raptor_fuzzing._surface_env_advisory(out)
    assert capsys.readouterr().out == ""
