"""``raptor codeql --binary-edges`` without radare2 says so twice."""

import sys

import pytest

import raptor_codeql


@pytest.mark.parametrize("ends", [None, 3])
def test_the_notice_frames_the_run(tmp_path, monkeypatch, capsys, ends):
    from core.analysis import binary_oracle_cli

    def workflow(_args):
        print("SUMMARY")
        if ends:
            sys.exit(ends)

    monkeypatch.setattr(binary_oracle_cli.shutil, "which", lambda *_a, **_k: None)
    monkeypatch.setattr(binary_oracle_cli, "apply_to_config", lambda *_a, **_k: ())
    monkeypatch.setattr("core.project.trust.apply_project_trust_flags", lambda _args: None)
    monkeypatch.setattr("core.project.trust.apply_project_sandbox_floor", lambda _args: None)
    monkeypatch.setattr(raptor_codeql, "run_autonomous_workflow", workflow)
    monkeypatch.setattr(sys, "argv", ["raptor codeql", "--repo", str(tmp_path), "--binary-edges"])

    if ends:
        with pytest.raises(SystemExit) as stopped:
            raptor_codeql.main()
        assert stopped.value.code == ends
    else:
        raptor_codeql.main()

    shown = capsys.readouterr()
    assert "radare2 (r2) is missing" in shown.err
    assert "radare2 (r2) is missing" in shown.out.split("SUMMARY")[1]
