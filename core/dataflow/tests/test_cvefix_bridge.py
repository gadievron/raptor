"""Tests for the harvest->synthesize bridge (CodeQL + LLM stubbed)."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from core.dataflow import cvefix_bridge, cvefix_walk
from core.dataflow.barrier_synth import SynthResult
from core.dataflow.cvefix_loader import CveFixPair


from core.testing.module_bindings import patch_module_attribute

def _pair(cwe="CWE-89", lang="Python", fix="f1"):
    return CveFixPair("CVE-X", cwe, "https://github.com/o/a", lang, fix, "p1")


def _sarif_for(uri: str, line: int = 1) -> dict:
    return {
        "runs": [{
            "results": [{
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": line},
                    },
                }],
            }],
        }],
    }


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("name = input()\nopen(name)\n")
    return root


def test_norm_uri_strips_scheme_and_leading_slash():
    assert cvefix_bridge._norm_uri("src/a.py") == "src/a.py"
    assert cvefix_bridge._norm_uri("file:///abs/a.py") == "abs/a.py"
    assert cvefix_bridge._norm_uri("file:src/a.py") == "src/a.py"


def test_norm_uri_is_textual_only():
    # _norm_uri deliberately does not neutralize '..'; containment
    # is _resolve_in_repo's job.
    assert cvefix_bridge._norm_uri("file:///a/b.py") == "a/b.py"
    assert cvefix_bridge._norm_uri("../x") == "../x"


# ---------------------------------------------------------------------------
# SARIF artifact-URI containment — URIs from an untrusted corpus repo
# must not read host files outside the clone
# ---------------------------------------------------------------------------

def test_resolve_in_repo_plain_relative_uri(repo):
    resolved = cvefix_bridge._resolve_in_repo(repo, "app.py")
    assert resolved == (repo / "app.py").resolve()


def test_resolve_in_repo_strips_file_scheme(repo):
    assert cvefix_bridge._resolve_in_repo(repo, "file:app.py") is not None


def test_resolve_in_repo_rejects_dotdot_traversal(repo, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("host-only")
    assert cvefix_bridge._resolve_in_repo(repo, "../secret.txt") is None
    assert cvefix_bridge._resolve_in_repo(repo, "a/../../secret.txt") is None


def test_resolve_in_repo_absolute_style_uri_stays_in_repo(repo, tmp_path):
    # Leading slashes are stripped (SARIF file:///abs form), so the
    # remainder is joined under the repo — the resolved path stays
    # inside the clone and never names the real host file.
    secret = tmp_path / "secret.txt"
    secret.write_text("host-only")
    resolved = cvefix_bridge._resolve_in_repo(repo, f"file://{secret}")
    assert resolved is None or (
        resolved.is_relative_to(repo.resolve()) and not resolved.is_file()
    )


def test_resolve_in_repo_rejects_symlink_escape(repo, tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("host-only")
    (repo / "link.txt").symlink_to(outside)
    assert cvefix_bridge._resolve_in_repo(repo, "link.txt") is None


def test_extract_proposal_traversal_uri_yields_none(repo, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("HOSTSECRET")
    sarif = tmp_path / "res.sarif"
    sarif.write_text(json.dumps(_sarif_for("../secret.txt")))
    assert cvefix_bridge._extract_proposal(sarif, repo, _pair(cwe="CWE-22")) is None


def test_extract_proposal_in_repo_uri_still_extracts(repo, tmp_path):
    sarif = tmp_path / "res.sarif"
    sarif.write_text(json.dumps(_sarif_for("app.py", line=2)))
    extracted = cvefix_bridge._extract_proposal(sarif, repo, _pair(cwe="CWE-22"))
    assert extracted is not None
    proposal, target_uri, target_line = extracted
    assert target_uri == "app.py"
    assert target_line == 2
    assert "open(name)" in proposal.source_context


def test_extract_proposal_source_read_is_capped(monkeypatch, tmp_path):
    """The post-fix source read routes through the shared capped
    reader — a huge repo file truncates, and content past the cap
    never reaches the proposal's prompt context."""
    monkeypatch.setattr(cvefix_bridge, "_git_diff", lambda *a, **k: "")
    monkeypatch.setattr(
        cvefix_bridge, "_git_diff_other_files", lambda *a, **k: "")
    real = cvefix_bridge.read_contained_text_capped

    def tiny_cap(root, path, max_chars=None, **kw):
        return real(root, path, max_chars=256, **kw)

    monkeypatch.setattr(cvefix_bridge, "read_contained_text_capped", tiny_cap)
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(
        "name = input()\nopen(name)\n"
        + "pad = 0\n" * 200
        + "TAIL_SENTINEL = 1\n"
    )
    sarif = tmp_path / "res.sarif"
    sarif.write_text(json.dumps(_sarif_for("app.py", line=2)))
    extracted = cvefix_bridge._extract_proposal(
        sarif, root, _pair(cwe="CWE-22"))
    assert extracted is not None
    proposal, _, _ = extracted
    assert "TAIL_SENTINEL" not in proposal.source_context


def test_extract_proposal_traversal_content_never_reaches_prompt(repo, tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("HOSTSECRET")
    sarif = tmp_path / "res.sarif"
    sarif.write_text(json.dumps(_sarif_for("file:../secret.txt")))
    extracted = cvefix_bridge._extract_proposal(sarif, repo, _pair(cwe="CWE-22"))
    assert extracted is None


def test_extract_proposal_reads_source_and_returns_target_uri(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(cvefix_bridge, "_git_diff", lambda *a, **k: "")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("import os\nx = req()\nos.system(x)\nsafe()\n")
    sarif = tmp_path / "a.sarif"
    sarif.write_text(json.dumps({"runs": [{"results": [{"locations": [
        {"physicalLocation": {"artifactLocation": {"uri": "app.py"},
                              "region": {"startLine": 3}}}]}]}]}))
    out = cvefix_bridge._extract_proposal(sarif, repo, _pair(cwe="CWE-78"))
    assert out is not None
    proposal, target_uri, target_line = out
    assert target_uri == "app.py" and target_line == 3
    assert proposal.sink_class == "cmdi" and proposal.language == "python"
    assert proposal.sink_snippet == "os.system(x)"
    assert proposal.finding_id == "CVE-X:CWE-78:app.py:3"


def test_extract_proposal_includes_fix_diff(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(cvefix_bridge, "_git_diff", lambda *a, **k: "+ if safe(x): ...")
    monkeypatch.setattr(cvefix_bridge, "_git_diff_other_files", lambda *a, **k: "")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("os.system(x)\n")
    sarif = tmp_path / "a.sarif"
    sarif.write_text(json.dumps({"runs": [{"results": [{"locations": [
        {"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 1}}}]}]}]}))
    proposal_result = cvefix_bridge._extract_proposal(sarif, repo, _pair(cwe="CWE-78"))
    assert proposal_result is not None
    proposal, _, _ = proposal_result
    assert "fix diff" in proposal.source_context and "+ if safe(x)" in proposal.source_context


def test_extract_proposal_includes_other_fix_files(monkeypatch, tmp_path: Path):
    """Regression: cross-file fixes (validator in helper, sink in
    middleware) need the helper's diff in the proposer context — without
    it the LLM has no validator source to model and hallucinates.
    Pin the integration: ``_git_diff_other_files`` output reaches the
    proposal's source_context with the framing the prompt expects."""
    monkeypatch.setattr(cvefix_bridge, "_git_diff", lambda *a, **k: "")
    monkeypatch.setattr(
        cvefix_bridge, "_git_diff_other_files",
        lambda *a, **k: ("# file: server/helpers/dns.ts\n"
                         "+ async function isResolvingToUnicastOnly(h) { ... }"),
    )
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "mock-object-storage.ts").write_text("fetch(url)\n")
    sarif = tmp_path / "a.sarif"
    sarif.write_text(json.dumps({"runs": [{"results": [{"locations": [{"physicalLocation":
        {"artifactLocation": {"uri": "mock-object-storage.ts"},
         "region": {"startLine": 1}}}]}]}]}))
    proposal_result = cvefix_bridge._extract_proposal(
        sarif, repo, _pair(cwe="CWE-918", lang="TypeScript"))
    assert proposal_result is not None
    proposal, _, _ = proposal_result
    assert "other fix-touched files" in proposal.source_context
    assert "isResolvingToUnicastOnly" in proposal.source_context
    assert "server/helpers/dns.ts" in proposal.source_context


# ---------------------------------------------------------------------------
# Test-path heuristic + cross-file diff assembly
# ---------------------------------------------------------------------------

def test_is_test_path_recognises_common_conventions():
    """Every flagged pattern must catch real test-file shapes from each
    language we walk; non-test files must NOT match."""
    # Test paths (these MUST match):
    for p in [
        "server/tests/api/check-params/video-imports.ts",
        "src/test/java/com/example/FooTest.java",
        "src/test/java/com/example/TestFoo.java",
        "src/test/java/com/example/FooTests.java",
        "internal/server/server_test.go",
        "tests/test_app.py",
        "spec/models/user_spec.rb",
        "src/__tests__/helper.test.tsx",
        "app/foo.spec.ts",
        "components/Header.test.jsx",
        "lib/__tests__/helper.test.js",
    ]:
        assert cvefix_bridge._is_test_path(p), f"should be test: {p}"
    # Non-test paths (these MUST NOT match — false positives lose the validator):
    for p in [
        "server/helpers/dns.ts",
        "server/middlewares/validators/videos/video-imports.ts",
        "src/main/java/com/example/Foo.java",
        "internal/server/server.go",
        "src/foo.py",
        "lib/user.rb",
        "components/Header.tsx",
        # Edge: a file literally named ``test.go`` (not ``foo_test.go``) is
        # NOT a Go test file by convention — pin that we don't false-pos.
        "cmd/test.go",
    ]:
        assert not cvefix_bridge._is_test_path(p), f"should NOT be test: {p}"


def test_git_diff_other_files_excludes_sink_and_tests(monkeypatch, tmp_path: Path):
    """``_git_diff_other_files`` must skip the sink URI and any test paths;
    the remaining files' diffs are concatenated with file-header lines."""
    monkeypatch.setattr(
        cvefix_bridge, "_git_touched_files",
        lambda *a, **k: ["server/helpers/dns.ts",
                          "server/middlewares/x.ts",
                          "server/tests/check-x.ts",         # test, must skip
                          "mock-object-storage.ts"],         # sink, must skip
    )
    seen_files: list = []

    def fake_diff(repo, parent, fix, uri, *, cap=200, timeout=60):
        seen_files.append(uri)
        return f"+ change in {uri}"

    monkeypatch.setattr(cvefix_bridge, "_git_diff", fake_diff)
    out = cvefix_bridge._git_diff_other_files(
        tmp_path, "p", "f", "mock-object-storage.ts")
    # sink-file and test-file diffs must NOT have been requested:
    assert "mock-object-storage.ts" not in seen_files
    assert all("/tests/" not in p for p in seen_files)
    # remaining files appear with file-header annotation:
    assert "# file: server/helpers/dns.ts" in out
    assert "# file: server/middlewares/x.ts" in out
    # per-file order preserved (deterministic for reproducibility):
    assert out.index("dns.ts") < out.index("x.ts")


def test_git_diff_other_files_respects_total_cap(monkeypatch, tmp_path: Path):
    """Total-cap protects the LLM context budget on fixes touching many
    files.  Past the cap, the harvester stops adding new files."""
    monkeypatch.setattr(
        cvefix_bridge, "_git_touched_files",
        lambda *a, **k: [f"f{i}.py" for i in range(20)],
    )
    monkeypatch.setattr(
        cvefix_bridge, "_git_diff",
        lambda *a, **k: "\n".join([f"+ line {j}" for j in range(50)]),
    )
    out = cvefix_bridge._git_diff_other_files(
        tmp_path, "p", "f", "sink.py", total_cap=80, per_file_cap=50)
    # Verify total cap is approximately respected (within 1 chunk worth of
    # overshoot due to header lines).  Stricter: at least one file dropped.
    n_files_included = out.count("# file:")
    assert n_files_included < 20, "total_cap not enforced"
    # Truncation marker appears when a per-file or total cap is hit:
    assert "truncated" in out or n_files_included < 20


def test_git_diff_other_files_empty_when_only_sink_touched(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(
        cvefix_bridge, "_git_touched_files",
        lambda *a, **k: ["mock-object-storage.ts"],
    )
    out = cvefix_bridge._git_diff_other_files(
        tmp_path, "p", "f", "mock-object-storage.ts")
    assert out == ""


def test_git_diff_argv_carries_safety_pins(monkeypatch, tmp_path: Path):
    """The diff runs against a cloned CVE repo — hostile .git/config
    must be neutralised by the strict read-only pins, and the diff
    must disable external drivers explicitly."""
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))

        class R:
            returncode = 0
            stdout = "+ guarded\n"
        return R()

    patch_module_attribute(monkeypatch, cvefix_bridge, "subprocess", "run", fake_run)
    cvefix_bridge._git_diff(tmp_path, "a" * 40, "b" * 40, "src/a.py")
    cvefix_bridge._git_touched_files(tmp_path, "a" * 40, "b" * 40)

    assert len(calls) == 2
    for argv in calls:
        assert argv[0] == "git"
        assert "core.hooksPath=/dev/null" in argv
        assert "core.fsmonitor=" in argv
        assert "protocol.allow=never" in argv
        assert "core.sshCommand=false" in argv
        assert "diff.external=" in argv
        # diff.external= fails loudly on diffs that forgot to disable
        # external drivers — every diff here must opt out explicitly.
        assert "--no-ext-diff" in argv


@pytest.mark.parametrize("parent,fix", [
    ("--upload-pack=/tmp/pwn", "a" * 40),
    ("a" * 40, "--upload-pack=/tmp/pwn"),
    ("", "a" * 40),
    ("a" * 40, "deadbeef;rm"),
    ("A" * 40, "b" * 40),       # uppercase fails the lowercase-hex gate
    ("abc123", "b" * 40),       # below the 7-char abbreviation floor
])
def test_git_helpers_refuse_non_hex_hashes(
    monkeypatch, tmp_path: Path, parent: str, fix: str,
):
    """DB-sourced hashes that fail the hex gate never reach a git argv —
    both helpers refuse before any subprocess is spawned (an
    option-shaped "hash" like ``--upload-pack=<cmd>`` would otherwise
    parse as a git option)."""
    def no_spawn(*a, **k):
        raise AssertionError("subprocess must not be invoked")

    patch_module_attribute(monkeypatch, cvefix_bridge, "subprocess", "run", no_spawn)
    assert cvefix_bridge._git_diff(tmp_path, parent, fix, "f.py") == ""
    assert cvefix_bridge._git_touched_files(tmp_path, parent, fix) == []


def test_git_diff_still_works_under_pins(tmp_path: Path):
    """Functional: the strict pins + --no-ext-diff must not break a
    plain commit..commit diff on a real repository."""
    import subprocess as sp

    repo = tmp_path / "repo"
    repo.mkdir()
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path),
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}

    def git(*args):
        sp.run(["git", "-C", str(repo), "-c", "user.name=t",
                "-c", "user.email=t@t", *args],
               check=True, capture_output=True, env=env)

    git("init", "-q")
    (repo / "a.py").write_text("x = 1\n")
    git("add", "a.py")
    git("commit", "-qm", "one")
    parent = sp.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                    capture_output=True, text=True, env=env,
                    check=True).stdout.strip()
    (repo / "a.py").write_text("if ok:\n    x = 1\n")
    git("add", "a.py")
    git("commit", "-qm", "two")
    fix = sp.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                 capture_output=True, text=True, env=env,
                 check=True).stdout.strip()

    diff = cvefix_bridge._git_diff(repo, parent, fix, "a.py")
    assert "if ok" in diff
    touched = cvefix_bridge._git_touched_files(repo, parent, fix)
    assert touched == ["a.py"]


def test_git_touched_files_returns_empty_on_subprocess_fail(monkeypatch, tmp_path: Path):
    """Failure isolation: if `git diff --name-only` errors, callers
    silently fall back to sink-file-only context (the original behaviour),
    not abort the synth."""
    def fake_run(*a, **k):
        raise OSError("simulated git failure")
    patch_module_attribute(monkeypatch, cvefix_bridge, "subprocess", "run", fake_run)
    assert cvefix_bridge._git_touched_files(tmp_path, "a" * 40, "b" * 40) == []


def test_format_path_renders_codeflow_source_to_sink():
    def step(uri, line, msg):
        return {"location": {"physicalLocation": {"artifactLocation": {"uri": uri},
                "region": {"startLine": line}}, "message": {"text": msg}}}
    result = {"codeFlows": [{"threadFlows": [{"locations": [
        step("app.py", 6, "request"), step("app.py", 17, "host"),
        step("app.py", 20, "os.system")]}]}]}
    out = cvefix_bridge._format_path(result)
    assert "tainted dataflow path" in out
    assert "app.py:6" in out and "request" in out          # source
    assert "app.py:17" in out and "host" in out            # the value to protect
    assert "app.py:20" in out                              # sink
    assert cvefix_bridge._format_path({}) == ""            # no codeFlows -> empty


def test_extract_proposal_none_when_no_location(tmp_path: Path):
    sarif = tmp_path / "a.sarif"
    sarif.write_text(json.dumps({"runs": [{"results": []}]}))
    assert cvefix_bridge._extract_proposal(sarif, tmp_path, _pair()) is None


def test_synthesize_one_build_mode_from_status(monkeypatch, tmp_path: Path):
    seen = {}
    monkeypatch.setattr(cvefix_bridge, "_TIER0_AVAILABLE", False)
    monkeypatch.setattr(cvefix_walk, "_fetch_pair", lambda *a, **k: True)

    def fake_build(src, commit, db, lang, codeql_bin, timeout, build_mode=None):
        seen["mode"] = build_mode
        return True

    monkeypatch.setattr(cvefix_walk, "_build_db", fake_build)
    monkeypatch.setattr(cvefix_bridge, "_run_query", lambda *a, **k: True)
    prop = cvefix_bridge.BarrierProposal("sqli", "fid", "exec(x)", "ctx", "java")
    monkeypatch.setattr(cvefix_bridge, "_extract_proposal", lambda *a, **k: (prop, "a.java", 1))
    monkeypatch.setattr(cvefix_bridge, "run_synthesis_loop",
                        lambda *a, **k: SynthResult(query_ql="q", after_count=0, before_count=1))
    jv = _pair(lang="Java", fix="fj")
    cvefix_bridge._synthesize_one(jv, work_dir=tmp_path / "w1", proposer=lambda *a: "", status="ok")
    assert seen["mode"] == "none"                      # buildless-found Java
    cvefix_bridge._synthesize_one(jv, work_dir=tmp_path / "w2", proposer=lambda *a: "", status="ok_built")
    assert seen["mode"] == "autobuild"                 # autobuild-found Java -> rebuild same way
    cvefix_bridge._synthesize_one(_pair(lang="Python"), work_dir=tmp_path / "w3",
                                 proposer=lambda *a: "", status="ok")
    assert seen["mode"] is None                        # source lang
    # Autobuild-only language: no buildless extractor exists, the DB
    # create executes the repo's build — mode must be declared
    # autobuild so _build_db takes its fail-closed sandboxed route
    # (mode=None would run the untrusted build unsandboxed).
    cvefix_bridge._synthesize_one(_pair(lang="Go", fix="fg"), work_dir=tmp_path / "w4",
                                 proposer=lambda *a: "", status="ok")
    assert seen["mode"] == "autobuild"


def test_synthesize_one_happy_path_returns_sound_query(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(cvefix_bridge, "_TIER0_AVAILABLE", False)
    monkeypatch.setattr(cvefix_walk, "_fetch_pair", lambda *a, **k: True)
    monkeypatch.setattr(cvefix_walk, "_build_db", lambda *a, **k: True)
    monkeypatch.setattr(cvefix_bridge, "_run_query", lambda *a, **k: True)
    prop = cvefix_bridge.BarrierProposal("sqli", "CVE-X:CWE-89:a.py:3", "exec(x)", "ctx", "python")
    monkeypatch.setattr(cvefix_bridge, "_extract_proposal", lambda *a, **k: (prop, "a.py", 3))
    monkeypatch.setattr(cvefix_bridge, "run_synthesis_loop",
                        lambda *a, **k: SynthResult(query_ql="SOUND_QL", after_count=0, before_count=1))
    status, fid, backend, sq, _detail = cvefix_bridge._synthesize_one(
        _pair(), work_dir=tmp_path / "w", proposer=lambda *a: "")
    assert status == "sound" and fid == "CVE-X:CWE-89:a.py:3"
    assert backend == "codeql" and sq == "SOUND_QL"


def test_synthesize_one_fetch_fail(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(cvefix_walk, "_fetch_pair", lambda *a, **k: False)
    assert cvefix_bridge._synthesize_one(_pair(), work_dir=tmp_path / "w",
                                        proposer=lambda *a: "") == ("fetch_fail", None, "", None, "")


def _results_db(path: Path):
    con = sqlite3.connect(str(path))
    try:
        con.execute(cvefix_walk._SCHEMA)

        def ins(fix, cwe, after):
            con.execute("INSERT INTO walk_results VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (fix, "CVE-" + fix, cwe, "Python", "https://github.com/o/a",
                         fix + "p", "ok", 1, after, 0.0))
        ins("f1", "CWE-89", 1)   # candidate -> sound
        ins("f2", "CWE-79", 2)   # candidate -> not_sound
        ins("f3", "CWE-78", 1)   # candidate -> build_fail (pipeline error)
        ins("f4", "CWE-22", 0)   # after==0 -> NOT a candidate
        con.commit()
    finally:
        con.close()


def test_synthesize_from_results_aggregates_persists_resumes(monkeypatch, tmp_path: Path):
    results, synth = tmp_path / "r.db", tmp_path / "s.db"
    _results_db(results)
    outcomes = {"f1": ("sound", "f1:id", "smt", "smt:charset:[a-z]+@x:1", "tier0 unsat"),
                "f2": ("not_sound", "f2:id", "codeql", "QL2", "suppress_fp_failed(after=2)"),
                "f3": ("build_fail", None, "", None, "")}
    calls = []

    def fake(pair, **kw):
        calls.append(pair.fix_hash)
        return outcomes[pair.fix_hash]

    monkeypatch.setattr(cvefix_bridge, "_synthesize_one", fake)
    report = cvefix_bridge._synthesize_from_results(
        results, synth_db=synth, work_dir=tmp_path / "w", proposer=lambda *a: "", log=lambda *a: None)
    assert sorted(calls) == ["f1", "f2", "f3"]                 # f4 excluded (after==0)
    assert report.total == 2 and report.sound == 1 and report.not_sound == 1
    assert report.suppression_rate == 0.5                      # f3 excluded from rate
    with closing(sqlite3.connect(str(synth))) as con:
        with con:
            # barrier query persisted for sound AND not_sound; reason persisted too;
            # backend column distinguishes Tier 0 (smt) from Tier 2 (codeql)
            assert con.execute("SELECT barrier_query FROM synth_results WHERE fix_hash='f1'").fetchone()[0] == "smt:charset:[a-z]+@x:1"
            assert con.execute("SELECT backend FROM synth_results WHERE fix_hash='f1'").fetchone()[0] == "smt"
            assert con.execute("SELECT barrier_query FROM synth_results WHERE fix_hash='f2'").fetchone()[0] == "QL2"
            assert con.execute("SELECT backend FROM synth_results WHERE fix_hash='f2'").fetchone()[0] == "codeql"
            assert con.execute("SELECT detail FROM synth_results WHERE fix_hash='f2'").fetchone()[0] == "suppress_fp_failed(after=2)"

    # resume: re-run reprocesses nothing
    calls.clear()
    cvefix_bridge._synthesize_from_results(
        results, synth_db=synth, work_dir=tmp_path / "w", proposer=lambda *a: "", log=lambda *a: None)
    assert calls == []


def test_synthesize_from_results_crash_isolation(monkeypatch, tmp_path: Path):
    results, synth = tmp_path / "r.db", tmp_path / "s.db"
    _results_db(results)

    def boom(pair, **kw):
        if pair.fix_hash == "f2":
            raise RuntimeError("codeql exploded")
        return ("sound", pair.fix_hash + ":id", "codeql", "QL", "")

    monkeypatch.setattr(cvefix_bridge, "_synthesize_one", boom)
    report = cvefix_bridge._synthesize_from_results(
        results, synth_db=synth, work_dir=tmp_path / "w", proposer=lambda *a: "", log=lambda *a: None)
    # f2 crashed -> recorded as error (excluded), f1+f3 still synthesized
    assert report.sound == 2
    with closing(sqlite3.connect(str(synth))) as con:
        with con:
            assert con.execute("SELECT status FROM synth_results WHERE fix_hash='f2'").fetchone()[0] == "error"
            assert con.execute("SELECT backend FROM synth_results WHERE fix_hash='f2'").fetchone()[0] == ""


def test_synthesize_from_results_newest_first_order(monkeypatch, tmp_path: Path):
    results, synth = tmp_path / "r.db", tmp_path / "s.db"
    _results_db(results)
    calls: list[str] = []

    def record_pair(pair: CveFixPair, **kwargs: object) -> tuple[str, str, str, None, str]:
        calls.append(pair.cve_id)
        return ("not_sound", "id", "codeql", None, "")

    monkeypatch.setattr(cvefix_bridge, "_synthesize_one", record_pair)
    cvefix_bridge._synthesize_from_results(
        results, synth_db=synth, work_dir=tmp_path / "w", proposer=lambda *a: "",
        newest_first=True, log=lambda *a: None)
    assert calls == ["CVE-f3", "CVE-f2", "CVE-f1"]             # cve_id DESC (f4 excluded: after==0)


def _tier0_setup(monkeypatch, *, tier0_result):
    """Stub the around-Tier-0 bridge plumbing.  Each test specifies what
    try_tier0 returns and the after/before DB builds are intercepted so we
    can assert which were called."""
    from core.dataflow import smt_barrier
    monkeypatch.setattr(cvefix_walk, "_fetch_pair", lambda *a, **k: True)
    builds: list = []

    def fake_build(src, commit, db, lang, codeql_bin, timeout, build_mode=None):
        builds.append(commit)
        return True

    monkeypatch.setattr(cvefix_walk, "_build_db", fake_build)
    monkeypatch.setattr(cvefix_bridge, "_run_query", lambda *a, **k: True)
    prop = cvefix_bridge.BarrierProposal(
        "pathtrav", "CVE-X:CWE-22:app.py:3", "open(x)", "ctx", "python")
    monkeypatch.setattr(cvefix_bridge, "_extract_proposal",
                        lambda *a, **k: (prop, "app.py", 3))
    monkeypatch.setattr(cvefix_bridge, "_git_diff",
                        lambda *a, **k: "+ if not re.match(r\"^[A-Za-z0-9]+$\", x): pass")
    monkeypatch.setattr(cvefix_bridge, "try_tier0",
                        lambda *a, **k: tier0_result)
    # Tier 2: pretend the run_synthesis_loop produces a sound CodeQL guard.
    monkeypatch.setattr(cvefix_bridge, "run_synthesis_loop",
                        lambda *a, **k: SynthResult(
                            query_ql="TIER2_QL", after_count=0, before_count=1))
    return builds, smt_barrier


def test_synthesize_one_tier0_short_circuits_sound(monkeypatch, tmp_path: Path):
    """Tier 0 SOUND -> backend=smt, artifact in barrier_query, no before-DB
    build (the whole point of the free first-pass)."""
    from core.dataflow.smt_barrier import Tier0Result, Tier0Status, ValidatorSpec
    spec = ValidatorSpec(kind="charset", var_name="x", charset="A-Za-z0-9",
                         source_line="if not re.match(...)")
    t0 = Tier0Result(
        Tier0Status.SOUND, "UNSAT: no string in [A-Za-z0-9]+ can contain '/'",
        spec=spec, artifact="smt:charset:[A-Za-z0-9]+@app.py:3",
        extras={"validator_line": 3, "var_name": "x"})
    builds, _ = _tier0_setup(monkeypatch, tier0_result=t0)
    pair = _pair(cwe="CWE-22")
    status, _fid, backend, bq, detail = cvefix_bridge._synthesize_one(
        pair, work_dir=tmp_path / "w", proposer=lambda *a: "RAISES_IF_CALLED")
    assert status == "sound"
    assert backend == "smt"
    assert bq == "smt:charset:[A-Za-z0-9]+@app.py:3"
    assert "UNSAT" in detail
    assert builds == [pair.fix_hash]            # only after-DB; no before-DB


def test_synthesize_one_tier0_not_applicable_falls_through(monkeypatch, tmp_path: Path):
    from core.dataflow.smt_barrier import Tier0Result, Tier0Status
    t0 = Tier0Result(Tier0Status.NOT_APPLICABLE,
                     "no recognised charset/regex validator in fix diff")
    builds, _ = _tier0_setup(monkeypatch, tier0_result=t0)
    pair = _pair(cwe="CWE-22")
    status, _fid, backend, bq, _detail = cvefix_bridge._synthesize_one(
        pair, work_dir=tmp_path / "w", proposer=lambda *a: "")
    assert status == "sound" and backend == "codeql" and bq == "TIER2_QL"
    # Tier 0 fell through -> before-DB WAS built
    assert builds == [pair.fix_hash, pair.parent_hash]


def test_synthesize_one_tier0_declined_falls_through(monkeypatch, tmp_path: Path):
    from core.dataflow.smt_barrier import Tier0Result, Tier0Status, ValidatorSpec
    spec = ValidatorSpec(kind="charset", var_name="x", charset="A-Za-z0-9_./",
                         source_line="if not...")
    t0 = Tier0Result(
        Tier0Status.DECLINED,
        "SAT: input '/' passes [A-Za-z0-9_./]+ yet still carries pathtrav danger",
        spec=spec, counterexample="/")
    builds, _ = _tier0_setup(monkeypatch, tier0_result=t0)
    pair = _pair(cwe="CWE-22")
    status, _fid, backend, bq, _detail = cvefix_bridge._synthesize_one(
        pair, work_dir=tmp_path / "w", proposer=lambda *a: "")
    assert status == "sound" and backend == "codeql" and bq == "TIER2_QL"
    assert builds == [pair.fix_hash, pair.parent_hash]


def test_synthesize_one_tier0_unavailable_falls_through(monkeypatch, tmp_path: Path):
    """When _TIER0_AVAILABLE is False (substrate missing / import failed),
    Tier 0 is skipped entirely and Tier 2 runs unchanged."""
    monkeypatch.setattr(cvefix_bridge, "_TIER0_AVAILABLE", False)
    # Use the same setup but the tier0_result is irrelevant since the gate
    # short-circuits before try_tier0 is consulted.
    builds, _ = _tier0_setup(monkeypatch, tier0_result=None)
    pair = _pair(cwe="CWE-22")
    status, _fid, backend, bq, _detail = cvefix_bridge._synthesize_one(
        pair, work_dir=tmp_path / "w", proposer=lambda *a: "")
    assert status == "sound" and backend == "codeql" and bq == "TIER2_QL"
    assert builds == [pair.fix_hash, pair.parent_hash]


def test_synthesize_one_tier0_skipped_when_no_diff(monkeypatch, tmp_path: Path):
    """No fix diff retrievable -> Tier 0 is not attempted at all (avoids
    calling try_tier0 with empty diff which would NOT_APPLICABLE anyway,
    saving a no-op call)."""
    from core.dataflow.smt_barrier import Tier0Status
    builds, _ = _tier0_setup(
        monkeypatch,
        tier0_result=type("R", (), {"status": Tier0Status.SOUND,
                                     "artifact": "should not be used",
                                     "reasoning": "should not be used"})())
    monkeypatch.setattr(cvefix_bridge, "_git_diff", lambda *a, **k: "")
    pair = _pair(cwe="CWE-22")
    status, _fid, backend, bq, _detail = cvefix_bridge._synthesize_one(
        pair, work_dir=tmp_path / "w", proposer=lambda *a: "")
    assert status == "sound" and backend == "codeql" and bq == "TIER2_QL"
    assert builds == [pair.fix_hash, pair.parent_hash]


def test_max_refine_attempts_threads_through_to_run_synthesis_loop(monkeypatch, tmp_path: Path):
    """The bridge's ``--max-refine-attempts`` CLI flag plumbs all the way
    down to ``run_synthesis_loop``; default 0 preserves the pre-existing
    no-refinement behaviour."""
    monkeypatch.setattr(cvefix_bridge, "_TIER0_AVAILABLE", False)
    monkeypatch.setattr(cvefix_walk, "_fetch_pair", lambda *a, **k: True)
    monkeypatch.setattr(cvefix_walk, "_build_db", lambda *a, **k: True)
    monkeypatch.setattr(cvefix_bridge, "_run_query", lambda *a, **k: True)
    prop = cvefix_bridge.BarrierProposal("sqli", "fid", "x", "ctx", "python")
    monkeypatch.setattr(cvefix_bridge, "_extract_proposal",
                        lambda *a, **k: (prop, "a.py", 3))
    seen: dict = {}

    def fake_loop(*args, **kwargs):
        seen["max_refine_attempts"] = kwargs.get("max_refine_attempts")
        return SynthResult(query_ql="QL", after_count=0, before_count=1)

    monkeypatch.setattr(cvefix_bridge, "run_synthesis_loop", fake_loop)

    cvefix_bridge._synthesize_one(_pair(), work_dir=tmp_path / "w0",
                                 proposer=lambda *a: "")
    assert seen["max_refine_attempts"] == 0                # default

    cvefix_bridge._synthesize_one(_pair(), work_dir=tmp_path / "w2",
                                 proposer=lambda *a: "", max_refine_attempts=2)
    assert seen["max_refine_attempts"] == 2


def test_run_synthesis_loop_diag_captures_last_error(tmp_path: Path):
    from core.dataflow.barrier_synth import BarrierProposal, run_synthesis_loop
    prop = BarrierProposal("sqli", "fid", "x", "ctx", "python")
    diag: dict = {}
    # proposer emits QL without the required predicate -> assembly ValueError every attempt
    res = run_synthesis_loop(prop, tmp_path / "a", tmp_path / "b",
                             proposer=lambda p, e: "predicate nope() { any() }",
                             work_dir=tmp_path / "s", max_attempts=2, diag=diag)
    assert res is None
    assert "proposedGuard" in diag["last_error"] and diag["attempts"] == 2


def test_resolve_in_repo_uses_shared_confine_chokepoint(tmp_path, monkeypatch):
    """Wiring pin: _resolve_in_repo must delegate to core.paths.confine."""
    from core.dataflow import cvefix_bridge as cb
    seen: dict = {}

    def fake_confine(base, candidate):
        seen["args"] = (base, candidate)
        return None

    monkeypatch.setattr(cb, "confine", fake_confine)
    assert cb._resolve_in_repo(tmp_path, "src/a.c") is None
    assert seen["args"] == (tmp_path, "src/a.c")
