"""Tests for the CVEfixes CodeQL walker (git/CodeQL steps stubbed)."""

from __future__ import annotations

import os
import shutil
import sqlite3
from contextlib import closing
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.dataflow import cvefix_walk
from core.dataflow.cvefix_loader import CveFixPair
from core.dataflow.cvefix_walk import (
    WalkResult,
    _process_pair,
    _promote_misses,
    query_for,
    walk,
)
from core.git.clone import safe_git_command, safe_git_readonly_command


from core.testing.module_bindings import patch_module_attribute

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def test_query_for_maps_lang_and_cwe():
    assert query_for("Python", "CWE-89") == "codeql/python-queries:Security/CWE-089/SqlInjection.ql"
    # TS routes through the javascript pack; CWE-22 uses TaintedPath (not PathInjection).
    assert query_for("TypeScript", "CWE-22") == "codeql/javascript-queries:Security/CWE-022/TaintedPath.ql"
    assert query_for("Python", "CWE-22") == "codeql/python-queries:Security/CWE-022/PathInjection.ql"
    assert query_for("Python", "CWE-999") is None
    # Ruby: distinct pack + lowercase path scheme + ReflectedXSS (not ReflectedXss).
    assert query_for("Ruby", "CWE-89") == "codeql/ruby-queries:queries/security/cwe-089/SqlInjection.ql"
    assert query_for("Ruby", "CWE-79") == "codeql/ruby-queries:queries/security/cwe-079/ReflectedXSS.ql"
    # Java: java-queries, Security/CWE/CWE-0XX path level, ExecTainted for cmdi.
    assert query_for("Java", "CWE-78") == "codeql/java-queries:Security/CWE/CWE-078/ExecTainted.ql"


def test_process_pair_build_mode_autopick(monkeypatch, tmp_path: Path):
    seen = {}
    monkeypatch.setattr(cvefix_walk, "_fetch_pair", lambda *a, **k: True)

    def fake_build(src, commit, db, lang, codeql_bin, timeout, build_mode=None, tunables=None):
        seen["lang"], seen["mode"] = lang, build_mode
        return True

    monkeypatch.setattr(cvefix_walk, "_build_db", fake_build)
    monkeypatch.setattr(cvefix_walk, "_count_query", lambda *a, **k: 0)
    java = CveFixPair("CVE-J", "CWE-89", "https://github.com/o/a", "Java", "fJ", "pJ")
    py = CveFixPair("CVE-P", "CWE-89", "https://github.com/o/p", "Python", "fP", "pP")
    _process_pair(java, work_dir=tmp_path)
    assert seen["lang"] == "java" and seen["mode"] == "none"   # buildless-compiled
    _process_pair(py, work_dir=tmp_path)
    assert seen["mode"] is None                                 # source lang, no flag
    _process_pair(java, work_dir=tmp_path, build_mode="autobuild")
    assert seen["mode"] == "autobuild"                          # explicit override (promote)


def _pair(cwe="CWE-89", lang="Python", fix="fix1"):
    return CveFixPair("CVE-X", cwe, "https://github.com/org/app", lang, fix, "par1")


def test_process_pair_yield(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(cvefix_walk, "_fetch_pair", lambda *a, **k: True)
    monkeypatch.setattr(cvefix_walk, "_build_db", lambda *a, **k: True)
    # _count_query called for after-db first, then before-db.
    counts = iter([1, 3])
    monkeypatch.setattr(cvefix_walk, "_count_query", lambda *a, **k: next(counts))
    res = _process_pair(_pair(), work_dir=tmp_path)
    assert res.status == "ok"
    assert res.after_count == 1 and res.before_count == 3
    assert res.is_yield


def test_process_pair_build_fail(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(cvefix_walk, "_fetch_pair", lambda *a, **k: True)
    monkeypatch.setattr(cvefix_walk, "_build_db", lambda *a, **k: False)
    res = _process_pair(_pair(), work_dir=tmp_path)
    assert res.status == "build_fail"
    assert not res.is_yield


def test_process_pair_no_query(tmp_path: Path):
    res = _process_pair(_pair(cwe="CWE-999"), work_dir=tmp_path)
    assert res.status == "no_query"


def _make_meta_db(path: Path):
    con = sqlite3.connect(str(path))
    try:
        con.executescript(
            "CREATE TABLE cwe_classification (cve_id TEXT, cwe_id TEXT);"
            "CREATE TABLE fixes (cve_id TEXT, hash TEXT, repo_url TEXT);"
            "CREATE TABLE commits (hash TEXT, repo_url TEXT, parents TEXT);"
            "CREATE TABLE repository (repo_url TEXT, repo_name TEXT, repo_language TEXT);"
        )
        G = "https://github.com/org/"
        for i in (1, 2):
            repo, h = f"{G}app{i}", f"fix{i}"
            con.execute("INSERT INTO cwe_classification VALUES(?,?)", (f"CVE-{i}", "CWE-89"))
            con.execute("INSERT INTO fixes VALUES(?,?,?)", (f"CVE-{i}", h, repo))
            con.execute("INSERT INTO commits VALUES(?,?,?)", (h, repo, f"['par{i}']"))
            con.execute("INSERT INTO repository VALUES(?,?,?)", (repo, f"app{i}", "Python"))
        con.commit()
    finally:
        con.close()


def test_walk_records_and_resumes(monkeypatch, tmp_path: Path):
    meta, results = tmp_path / "meta.db", tmp_path / "results.db"
    _make_meta_db(meta)
    calls = []

    def fake_process(pair, **kw):
        calls.append(pair.fix_hash)
        return WalkResult(pair.fix_hash, "ok", before_count=2, after_count=1)

    monkeypatch.setattr(cvefix_walk, "_process_pair", fake_process)
    summ = walk(meta, results, work_dir=tmp_path / "w", log=lambda *a: None)
    assert summ == {"total": 2, "yield": 2, "fp_candidate": 2}
    assert len(calls) == 2

    # Second walk: everything already recorded -> nothing reprocessed.
    calls.clear()
    walk(meta, results, work_dir=tmp_path / "w", log=lambda *a: None)
    assert calls == []
    with closing(sqlite3.connect(str(results))) as con:
        with con:
            assert con.execute("SELECT count(*) FROM walk_results").fetchone()[0] == 2


def test_walk_keeps_both_cwes_of_one_commit(monkeypatch, tmp_path: Path):
    """One fix commit mapped to two CWEs must produce two rows, not collapse."""
    meta, results = tmp_path / "meta.db", tmp_path / "results.db"
    con = sqlite3.connect(str(meta))
    try:
        con.executescript(
            "CREATE TABLE cwe_classification (cve_id TEXT, cwe_id TEXT);"
            "CREATE TABLE fixes (cve_id TEXT, hash TEXT, repo_url TEXT);"
            "CREATE TABLE commits (hash TEXT, repo_url TEXT, parents TEXT);"
            "CREATE TABLE repository (repo_url TEXT, repo_name TEXT, repo_language TEXT);"
        )
        repo = "https://github.com/org/app"
        con.execute("INSERT INTO fixes VALUES(?,?,?)", ("CVE-1", "fixA", repo))
        con.execute("INSERT INTO commits VALUES(?,?,?)", ("fixA", repo, "['parA']"))
        con.execute("INSERT INTO repository VALUES(?,?,?)", (repo, "app", "Python"))
        con.execute("INSERT INTO cwe_classification VALUES(?,?)", ("CVE-1", "CWE-89"))
        con.execute("INSERT INTO cwe_classification VALUES(?,?)", ("CVE-1", "CWE-79"))
        con.commit()
    finally:
        con.close()

    monkeypatch.setattr(
        cvefix_walk, "_process_pair",
        lambda pair, **kw: WalkResult(pair.fix_hash, "ok", before_count=1, after_count=1),
    )
    cvefix_walk.walk(meta, results, work_dir=tmp_path / "w", log=lambda *a: None)
    with closing(sqlite3.connect(str(results))) as con:
        with con:
            rows = con.execute(
                "SELECT cwe FROM walk_results WHERE fix_hash='fixA' ORDER BY cwe").fetchall()
    assert [r[0] for r in rows] == ["CWE-79", "CWE-89"]  # both kept, not collapsed


def test_promote_updates_only_on_recovery(monkeypatch, tmp_path: Path):
    results = tmp_path / "r.db"
    con = sqlite3.connect(str(results))
    try:
        con.execute(cvefix_walk._SCHEMA)

        def ins(fix, cwe, before):
            con.execute("INSERT INTO walk_results VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (fix, "CVE-" + fix, cwe, "Java", "https://github.com/o/a",
                         fix + "p", "ok", before, 0, 0.0))
        ins("f1", "CWE-89", 0)   # buildless miss -> autobuild recovers it
        ins("f2", "CWE-79", 0)   # buildless miss -> autobuild still finds nothing
        ins("f3", "CWE-22", 2)   # already yields -> not a promote candidate
        con.commit()
    finally:
        con.close()

    def fake(pair, **kw):
        assert kw.get("build_mode") == "autobuild"
        if pair.fix_hash == "f1":
            return WalkResult("f1", "ok", before_count=5, after_count=3)
        return WalkResult(pair.fix_hash, "ok", before_count=0, after_count=0)

    monkeypatch.setattr(cvefix_walk, "_process_pair", fake)
    summ = _promote_misses(results, work_dir=tmp_path / "w", log=lambda *a: None)
    assert summ == {"candidates": 2, "promoted": 1}             # f3 not a candidate
    with closing(sqlite3.connect(str(results))) as con:
        with con:
            got = {r[0]: (r[1], r[2], r[3]) for r in con.execute(
                "SELECT fix_hash, status, before_count, after_count FROM walk_results")}
    assert got["f1"] == ("ok_built", 5, 3)                     # promoted
    assert got["f2"] == ("ok", 0, 0)                           # unchanged (graceful)
    assert got["f3"] == ("ok", 2, 0)                           # untouched


def test_run_passes_safe_env(monkeypatch):
    from core.config import RaptorConfig
    monkeypatch.setattr(RaptorConfig, "get_safe_env", staticmethod(lambda *a, **k: {"SENT": "1"}))
    captured = {}

    def fake_run(cmd, **kw):
        captured.update(kw)
        return SimpleNamespace(returncode=0)

    patch_module_attribute(monkeypatch, cvefix_walk, "subprocess", "run", fake_run)
    assert cvefix_walk._run(["true"], 5) is True
    assert captured["env"] == {"SENT": "1"}            # sanitised env, not os.environ


def test_autobuild_fails_closed_without_sandbox(monkeypatch):
    """Untrusted autobuild must REFUSE rather than run unsandboxed."""
    import core.sandbox as sb
    monkeypatch.setattr(sb, "check_landlock_available", lambda: False)
    with pytest.raises(RuntimeError, match="refusing to autobuild"):
        cvefix_walk._run_autobuild_sandboxed(
            ["codeql", "database", "create"], work_root=Path("/tmp/x"),
            codeql_bin="codeql", timeout=10, lang="java")


def test_autobuild_rejects_lang_without_profile(monkeypatch):
    """Adding a compiled language must be intentional — a missing profile
    raises rather than silently routing to Maven's hosts."""
    import core.sandbox as sb
    monkeypatch.setattr(sb, "check_landlock_available", lambda: True)
    with pytest.raises(RuntimeError, match="no autobuild profile for lang='cpp'"):
        cvefix_walk._run_autobuild_sandboxed(
            ["codeql", "database", "create"], work_root=Path("/tmp/x"),
            codeql_bin="codeql", timeout=10, lang="cpp")


def test_query_for_maps_go():
    """Go pack uses the Security/CWE-0XX/ scheme (like JS/Python) with
    ReflectedXss (no second-s capital) and TaintedPath for path-traversal."""
    assert query_for("Go", "CWE-89") == "codeql/go-queries:Security/CWE-089/SqlInjection.ql"
    assert query_for("Go", "CWE-78") == "codeql/go-queries:Security/CWE-078/CommandInjection.ql"
    assert query_for("Go", "CWE-79") == "codeql/go-queries:Security/CWE-079/ReflectedXss.ql"
    assert query_for("Go", "CWE-22") == "codeql/go-queries:Security/CWE-022/TaintedPath.ql"
    assert query_for("Go", "CWE-918") == "codeql/go-queries:Security/CWE-918/RequestForgery.ql"
    # Go pack has no CodeInjection.ql — matches the Java omission convention.
    assert query_for("Go", "CWE-94") is None


def test_process_pair_routes_go_through_autobuild(monkeypatch, tmp_path: Path):
    """Go has no buildless extractor; default mode must be ``autobuild``
    so the walker uses the sandboxed path instead of running ``go build``
    unsandboxed.  Compare with Java's default ``none`` and Python's no-flag."""
    seen = {}
    monkeypatch.setattr(cvefix_walk, "_fetch_pair", lambda *a, **k: True)

    def fake_build(src, commit, db, lang, codeql_bin, timeout, build_mode=None, tunables=None):
        seen["lang"], seen["mode"] = lang, build_mode
        return True

    monkeypatch.setattr(cvefix_walk, "_build_db", fake_build)
    monkeypatch.setattr(cvefix_walk, "_count_query", lambda *a, **k: 0)
    go = CveFixPair("CVE-G", "CWE-89", "https://github.com/o/g", "Go", "fG", "pG")
    _process_pair(go, work_dir=tmp_path)
    assert seen["lang"] == "go" and seen["mode"] == "autobuild"


def test_go_autobuild_env_redirects_module_cache(tmp_path: Path):
    """The Go autobuild env extender must redirect every Go cache/path
    into the work area so the sandboxed build doesn't escape Landlock's
    allow-write set.  GOCACHE was the load-bearing miss in the first
    Go walk — its absence caused 100% build_fail on 82 pairs."""
    env = cvefix_walk._go_autobuild_env(tmp_path)
    assert env["GOMODCACHE"] == str(tmp_path / "go-mod-cache")
    assert env["GOPATH"] == str(tmp_path / "gopath")
    assert env["GOCACHE"] == str(tmp_path / "go-build-cache")
    # -mod=mod allows the build to download missing modules; -mod=readonly
    # (the default in newer Go versions) would fail-closed without go.sum.
    assert env["GOFLAGS"] == "-mod=mod"


def test_autobuild_profiles_have_distinct_proxy_hosts():
    """Soundness check: the Java + Go profiles must NOT share a proxy host
    set — a copy/paste here would silently mis-route one language's
    module downloads, looking like build failures.

    Use ``set(...) >= {...}`` for the canonical-host membership checks
    rather than ``"host" in hosts_var``: CodeQL's
    ``py/incomplete-url-substring-sanitization`` FP-flags the latter on
    any list var that carries hostname-shaped strings.  Same FP class
    as the auth-vocab cleartext-logging issue — see memory
    ``feedback-codeql-cleartext-logging-auth-vocab-fp``.
    """
    java_set, _ = cvefix_walk._AUTOBUILD_PROFILES["java"]
    go_set, _ = cvefix_walk._AUTOBUILD_PROFILES["go"]
    assert set(java_set).isdisjoint(set(go_set)), \
        f"profiles share entries: {set(java_set) & set(go_set)}"
    assert set(go_set) >= {"proxy.golang.org"}
    assert set(java_set) >= {"repo.maven.apache.org"}


def test_clean_go_caches_removes_readonly_module_cache(tmp_path: Path):
    """Regression: Go's ``GOMODCACHE`` is read-only by design (proxy treats
    cache contents as immutable), so a plain rmtree silently leaves it
    behind.  Without recursive ``S_IWUSR`` chmod before rmtree, modules
    cached from one project's `replace` directives corrupt the next
    project's build — surfaced as 42/82 walks regressing build_fail in
    the overnight v3 walk on 2026-06-01."""
    # Build a mini-cache shaped like Go's: read-only files at all depths.
    cache = tmp_path / "go-mod-cache" / "rsc.io" / "quote@v1.5.2"
    cache.mkdir(parents=True)
    (cache / "go.mod").write_text("module rsc.io/quote\n")
    (cache / "quote.go").write_text("package quote\n")
    # Mark everything read-only as Go does.
    for p in cache.rglob("*"):
        if not p.is_symlink():
            import stat
            p.chmod(p.stat().st_mode & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)
    # Sanity-check that a plain rmtree would fail.
    cvefix_walk._clean_go_caches(tmp_path)
    assert not (tmp_path / "go-mod-cache").exists(), \
        "_clean_go_caches must remove the read-only cache tree"


def test_clean_go_caches_skips_missing_dirs(tmp_path: Path):
    """No cache dirs present (e.g. first pair, or non-Go walk): no-op,
    not an error."""
    cvefix_walk._clean_go_caches(tmp_path)        # must not raise


def test_clean_go_caches_handles_all_three_locations(tmp_path: Path):
    """Pin that the cleanup walks every cache location the env-extender
    creates — GOMODCACHE, GOPATH, GOCACHE.  A missing one would leak
    state across pairs and silently re-introduce the corruption bug."""
    for sub in ("go-mod-cache", "gopath", "go-build-cache"):
        (tmp_path / sub).mkdir(parents=True)
        (tmp_path / sub / "marker").write_text("x")
    cvefix_walk._clean_go_caches(tmp_path)
    for sub in ("go-mod-cache", "gopath", "go-build-cache"):
        assert not (tmp_path / sub).exists(), f"{sub} not cleaned"


def test_codeql_tunables_appends_threads_unconditionally(tmp_path: Path):
    """``-j`` is always passed (we changed the codeql default of 1
    because it serializes the secondary HTML/JS extractor phase).
    Threads=0 means all-cores per the codeql docs."""
    t = cvefix_walk.CodeQLTunables()
    cmd = ["codeql", "database", "create"]
    t.append_to(cmd, include_disk_cache=True)
    assert "-j" in cmd and "0" in cmd
    # ram and max-disk-cache are unset (None) -> NOT appended.
    assert "-M" not in cmd
    assert not any(c.startswith("--max-disk-cache=") for c in cmd)


def test_codeql_tunables_with_ram_and_disk(tmp_path: Path):
    t = cvefix_walk.CodeQLTunables(threads=4, ram_mb=8192, max_disk_cache_mb=2048)
    cmd = ["codeql", "database", "create"]
    t.append_to(cmd, include_disk_cache=True)
    assert ["-j", "4"] == cmd[3:5]
    assert "-M" in cmd and "8192" in cmd
    assert "--max-disk-cache=2048" in cmd


def test_codeql_tunables_from_tuning_resolves_central_defaults(monkeypatch):
    """``CodeQLTunables.from_tuning()`` must source threads + ram from
    ``core.tuning``'s resolved config (the same source the rest of
    RAPTOR's CodeQL consumers use).  Pin the integration so a typo or
    schema rename here doesn't silently revert to baked-in defaults."""
    import core.tuning
    from core.tuning import Tuning

    fake_tuning = Tuning(
        codeql_enabled=True,
        codeql_ram_mb=8192, codeql_threads=12,
        codeql_max_disk_cache_mb=0,
        joern_enabled=True,
        joern_heap_mb=2048,
        joern_heap_ceiling_mb=65536,
        joern_cpg_timeout_s=300,
        joern_import_timeout_s=900,
        joern_query_timeout_s=300,
        max_semgrep_workers=4, max_codeql_workers=2,
        max_fuzz_parallel=4,
        max_inventory_workers=4, max_json_memo_mb=128,
    )
    monkeypatch.setattr(core.tuning, "get_tuning", lambda: fake_tuning)
    t = cvefix_walk.CodeQLTunables.from_tuning()
    assert t.threads == 12
    assert t.ram_mb == 8192


def test_codeql_tunables_from_tuning_operator_override_wins(monkeypatch):
    """Operator CLI args override tuning defaults — non-None values
    in the overrides dict take precedence per field."""
    import core.tuning
    from core.tuning import Tuning

    fake_tuning = Tuning(
        codeql_enabled=True,
        codeql_ram_mb=8192, codeql_threads=12,
        codeql_max_disk_cache_mb=0,
        joern_enabled=True,
        joern_heap_mb=2048,
        joern_heap_ceiling_mb=65536,
        joern_cpg_timeout_s=300,
        joern_import_timeout_s=900,
        joern_query_timeout_s=300,
        max_semgrep_workers=4, max_codeql_workers=2,
        max_fuzz_parallel=4,
        max_inventory_workers=4, max_json_memo_mb=128,
    )
    monkeypatch.setattr(core.tuning, "get_tuning", lambda: fake_tuning)
    # Override only threads; ram stays at tuning value.
    t = cvefix_walk.CodeQLTunables.from_tuning(
        overrides={"threads": 4, "ram_mb": None})
    assert t.threads == 4         # operator override
    assert t.ram_mb == 8192       # tuning default


def test_codeql_tunables_analyze_path_omits_max_disk_cache():
    """``codeql database analyze`` rejects --max-disk-cache as an unknown
    option; pin that the include_disk_cache=False path omits it so the
    analyze step doesn't fail with a flag error."""
    t = cvefix_walk.CodeQLTunables(max_disk_cache_mb=2048)
    cmd = ["codeql", "database", "analyze"]
    t.append_to(cmd, include_disk_cache=False)
    assert not any(c.startswith("--max-disk-cache=") for c in cmd)


def test_build_db_passes_tunables_into_create_command(monkeypatch, tmp_path: Path):
    """End-to-end pin: when an operator passes a tunables object, the
    codeql invocation includes the resource flags."""
    captured: dict = {}

    def fake_run(cmd, timeout):
        captured["cmd"] = list(cmd)
        return True

    monkeypatch.setattr(cvefix_walk, "_run", fake_run)
    monkeypatch.setattr(cvefix_walk, "_run_git", lambda *a, **k: True)
    src = tmp_path / "src"
    src.mkdir()
    db = tmp_path / "db"
    t = cvefix_walk.CodeQLTunables(threads=8, ram_mb=4096, max_disk_cache_mb=1024)
    ok = cvefix_walk._build_db(src, "abc1234", db, "python", "codeql", 120, None, tunables=t)
    assert ok
    cmd = captured["cmd"]
    # git checkout routes through _run_git (stubbed); _run sees only codeql.
    assert "-j" in cmd and "8" in cmd
    assert "-M" in cmd and "4096" in cmd
    assert "--max-disk-cache=1024" in cmd


def test_process_pair_finally_cleans_go_caches_after_each_pair(
        monkeypatch, tmp_path: Path):
    """End-to-end: process_pair must invoke _clean_go_caches for Go pairs
    so a stuck cache from pair N doesn't corrupt pair N+1.  Counter-
    test: Python pair must NOT trigger the cleanup (no-op also fine but
    pin the per-lang dispatch)."""
    monkeypatch.setattr(cvefix_walk, "_fetch_pair", lambda *a, **k: True)
    monkeypatch.setattr(cvefix_walk, "_build_db", lambda *a, **k: True)
    monkeypatch.setattr(cvefix_walk, "_count_query", lambda *a, **k: 0)
    cleaned: list = []
    monkeypatch.setattr(
        cvefix_walk, "_clean_go_caches",
        lambda wd: cleaned.append(("go", wd)),
    )
    go = CveFixPair("CVE-G", "CWE-89", "https://github.com/o/g", "Go", "fG", "pG")
    py = CveFixPair("CVE-P", "CWE-89", "https://github.com/o/p", "Python", "fP", "pP")
    _process_pair(go, work_dir=tmp_path)
    _process_pair(py, work_dir=tmp_path)
    # Only invocation-owned caches are reclaimed. Shared caches may
    # belong to another live worker; Python does not need this pass.
    assert [t[0] for t in cleaned] == ["go"], cleaned
    scratch = cleaned[0][1]
    assert scratch.parent == tmp_path
    assert scratch.name.startswith("pair-")


def test_walk_dedups_same_commit_cwe_across_cves(monkeypatch, tmp_path: Path):
    """One commit credited to two CVE ids (same fix_hash+cwe) is processed once."""
    meta, results = tmp_path / "meta.db", tmp_path / "results.db"
    con = sqlite3.connect(str(meta))
    try:
        con.executescript(
            "CREATE TABLE cwe_classification (cve_id TEXT, cwe_id TEXT);"
            "CREATE TABLE fixes (cve_id TEXT, hash TEXT, repo_url TEXT);"
            "CREATE TABLE commits (hash TEXT, repo_url TEXT, parents TEXT);"
            "CREATE TABLE repository (repo_url TEXT, repo_name TEXT, repo_language TEXT);"
        )
        repo = "https://github.com/org/app"
        con.execute("INSERT INTO commits VALUES(?,?,?)", ("fixA", repo, "['parA']"))
        con.execute("INSERT INTO repository VALUES(?,?,?)", (repo, "app", "Python"))
        for cve in ("CVE-1", "CVE-2"):                     # same commit, same CWE, two CVEs
            con.execute("INSERT INTO cwe_classification VALUES(?,?)", (cve, "CWE-89"))
            con.execute("INSERT INTO fixes VALUES(?,?,?)", (cve, "fixA", repo))
        con.commit()
    finally:
        con.close()

    calls: list[str] = []

    def record_pair(pair: CveFixPair, **kwargs: object) -> WalkResult:
        calls.append(pair.fix_hash)
        return WalkResult(pair.fix_hash, "ok", before_count=1, after_count=1)

    monkeypatch.setattr(cvefix_walk, "_process_pair", record_pair)
    cvefix_walk.walk(meta, results, work_dir=tmp_path / "w", log=lambda *a: None)
    assert calls == ["fixA"]                            # processed once, not twice


def test_walk_limit(monkeypatch, tmp_path: Path):
    meta, results = tmp_path / "meta.db", tmp_path / "results.db"
    _make_meta_db(meta)
    monkeypatch.setattr(
        cvefix_walk, "_process_pair",
        lambda pair, **kw: WalkResult(pair.fix_hash, "ok", before_count=0, after_count=0),
    )
    walk(meta, results, work_dir=tmp_path / "w", limit=1, log=lambda *a: None)
    with closing(sqlite3.connect(str(results))) as con:
        with con:
            assert con.execute("SELECT count(*) FROM walk_results").fetchone()[0] == 1


# ---------------------------------------------------------------------------
# Hardened git substrate (core.git shared helpers)
# ---------------------------------------------------------------------------


def _capture_run_git(monkeypatch):
    """Record every ``run_git`` call the walker makes, faking success.

    Argv hardening, env sanitisation, and byte-bounded capture are
    ``core.git.run.run_git``'s own contract (pinned in
    core/git/tests/test_run_git.py); the walker-level facts under test
    here are WHICH git args run and WHETHER the network posture was
    requested for each step.
    """
    calls: list[dict] = []

    def fake_run_git(args, *, network=False, timeout=None, **kw):
        calls.append({"args": list(args), "network": network,
                      "timeout": timeout})
        return subprocess.CompletedProcess(["git", *args], 0, "", "")

    monkeypatch.setattr(cvefix_walk, "run_git", fake_run_git)
    return calls


def test_fetch_pair_argv_is_hardened(monkeypatch, tmp_path: Path):
    """Every git invocation rides the shared hardened runner (a hostile
    clone's .git/config must never execute code): local steps request
    the STRICT read-only posture, only the fetch opts in to the
    network-capable posture (it genuinely needs a transport)."""
    calls = _capture_run_git(monkeypatch)
    sha = "f" * 40
    assert cvefix_walk._fetch_pair(
        "https://github.com/o/r", sha, tmp_path / "d", 60)
    assert len(calls) == 3
    init_call, remote_call, fetch_call = calls
    assert init_call["args"][0] == "init"
    assert remote_call["args"][2:4] == ["remote", "add"]
    assert init_call["network"] is False
    assert remote_call["network"] is False
    assert fetch_call["network"] is True  # fetch needs a transport
    assert fetch_call["args"] == [
        "-C", str(tmp_path / "d"), "fetch", "-q",
        "--depth", "2", "origin", "--", sha,
    ]
    for c in calls:
        # List argv only — never a shell string.
        assert isinstance(c["args"], list)
        assert all(isinstance(a, str) for a in c["args"])


def test_fetch_pair_rejects_non_hex_hash_before_any_git_call(
        monkeypatch, tmp_path: Path):
    """DB-sourced hashes are only semi-trusted: a poisoned row whose
    'hash' starts with '-' (e.g. ``--upload-pack=<cmd>``) must be
    rejected by the hex gate BEFORE any git invocation. Counter-leg:
    a valid full hash still runs the fetch sequence."""
    git_calls: list[tuple[object, ...]] = []

    def record_git(*args: object, **kwargs: object) -> bool:
        git_calls.append(args)
        return True

    monkeypatch.setattr(cvefix_walk, "_run_git", record_git)
    for bad in ("--upload-pack=touch${IFS}x", "-q", "HEAD", "fix1", "abc",
                "A" * 40, ""):
        assert not cvefix_walk._fetch_pair(
            "https://github.com/o/r", bad, tmp_path / "d", 60)
    assert git_calls == []

    assert cvefix_walk._fetch_pair(
        "https://github.com/o/r", "f" * 40, tmp_path / "d", 60)
    assert len(git_calls) == 3  # init, remote add, fetch


def test_build_db_rejects_non_hex_hash_before_any_git_call(
        monkeypatch, tmp_path: Path):
    """Same gate on the checkout leg: an option-shaped commit never
    reaches git argv; a valid hash proceeds through checkout."""
    git_calls: list[tuple[object, ...]] = []

    def record_git(*args: object, **kwargs: object) -> bool:
        git_calls.append(args)
        return True

    monkeypatch.setattr(cvefix_walk, "_run_git", record_git)
    monkeypatch.setattr(cvefix_walk, "_run", lambda cmd, timeout: True)
    src = tmp_path / "src"
    src.mkdir()
    assert not cvefix_walk._build_db(
        src, "--force", tmp_path / "db", "python", "codeql", 60)
    assert git_calls == []

    assert cvefix_walk._build_db(
        src, "0123abc", tmp_path / "db", "python", "codeql", 60)
    assert len(git_calls) == 1


@needs_git
def test_run_git_builds_argv_from_shared_helpers(monkeypatch):
    """_run_git delegates to core.git.run.run_git, which emits exactly
    what core.git's helpers build — one source of truth, no local flag
    lists to drift. Asserted at the real subprocess chokepoint over a
    purely local invocation (``git version`` dials nothing)."""
    import core.git.run as git_run

    cmds: list[list[str]] = []
    real_popen = git_run.subprocess.Popen

    def spy(cmd, *a, **kw):
        cmds.append(list(cmd))
        return real_popen(cmd, *a, **kw)

    patch_module_attribute(monkeypatch, git_run, "subprocess", "Popen", spy)
    assert cvefix_walk._run_git(["version"], 5)
    assert cvefix_walk._run_git(["version"], 5, network=True)
    assert cmds[0] == safe_git_readonly_command("version", hooks_checked=True)
    assert cmds[1] == safe_git_command("version", hooks_checked=True)


@needs_git
def test_run_git_env_from_safe_git_env(monkeypatch):
    """Env comes from the shared sanitised git env; proxy vars are kept
    only for the network path (the remote has no route without them on
    mandatory-egress-proxy hosts; local git ops never dial out)."""
    import core.git.run as git_run

    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("LD_PRELOAD", "/nonexistent/evil.so")
    envs: list[dict] = []
    real_popen = git_run.subprocess.Popen

    def spy(cmd, *a, **kw):
        envs.append(kw["env"])
        return real_popen(cmd, *a, **kw)

    patch_module_attribute(monkeypatch, git_run, "subprocess", "Popen", spy)
    cvefix_walk._run_git(["version"], 5)
    cvefix_walk._run_git(["version"], 5, network=True)
    assert "HTTPS_PROXY" not in envs[0]  # local git never dials out
    assert envs[1].get("HTTPS_PROXY") == "http://proxy.invalid:3128"
    assert all("LD_PRELOAD" not in e for e in envs)  # stripped on both


def test_build_db_checkout_routes_through_run_git(monkeypatch, tmp_path: Path):
    """The per-commit checkout operates on the untrusted clone and must
    go through the hardened local (non-network) git path."""
    git_calls = []

    def fake_run_git(args, timeout, *, network=False):
        git_calls.append((list(args), network))
        return True

    monkeypatch.setattr(cvefix_walk, "_run_git", fake_run_git)
    monkeypatch.setattr(cvefix_walk, "_run", lambda cmd, timeout: True)
    src = tmp_path / "src"
    src.mkdir()
    sha = "abc1234"
    assert cvefix_walk._build_db(src, sha, tmp_path / "db", "python", "codeql", 60)
    assert git_calls == [(["-C", str(src), "checkout", "-q", sha, "--"], False)]


def _hermetic_git_env(home: Path) -> dict:
    return {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
    }


def _make_src_repo(tmp_path: Path) -> tuple[Path, str, str]:
    """Local two-commit fixture repo; returns (path, fix_sha, parent_sha).
    ``uploadpack.allowAnySHA1InWant`` is enabled on the SOURCE side so a
    by-SHA fetch works (GitHub enables the equivalent server-side)."""
    src = tmp_path / "src"
    src.mkdir()
    env = _hermetic_git_env(tmp_path)

    def g(*args):
        subprocess.run(
            ["git", "-C", str(src), "-c", "user.name=t",
             "-c", "user.email=t@example.invalid",
             "-c", "commit.gpgsign=false", *args],
            check=True, capture_output=True, env=env,
        )

    subprocess.run(["git", "init", "-q", str(src)],
                   check=True, capture_output=True, env=env)
    (src / "a.py").write_text("x = 1\n")
    g("add", ".")
    g("commit", "-q", "-m", "parent commit")
    (src / "a.py").write_text("x = 2\n")
    g("add", ".")
    g("commit", "-q", "-m", "fix commit")
    g("config", "uploadpack.allowAnySHA1InWant", "true")
    r = subprocess.run(
        ["git", "-C", str(src), "rev-parse", "HEAD", "HEAD~1"],
        check=True, capture_output=True, text=True, env=env,
    )
    fix, parent = r.stdout.split()
    return src, fix, parent


@needs_git
def test_fetch_pair_functional_outputs_unchanged(monkeypatch, tmp_path: Path):
    """Hermetic end-to-end pin: the hardened substrate must not change
    WHAT is fetched — fix + parent both present after the depth-2 fetch,
    and the (strict-variant) checkout yields the right tree for each."""
    import core.git.run as git_run

    src, fix, parent = _make_src_repo(tmp_path)
    monkeypatch.setattr(
        git_run, "get_safe_git_env",
        lambda **kw: _hermetic_git_env(tmp_path),
    )
    dest = tmp_path / "clone"
    assert cvefix_walk._fetch_pair(str(src), fix, dest, 60)
    env = _hermetic_git_env(tmp_path)
    for sha in (fix, parent):
        proc = subprocess.run(
            ["git", "-C", str(dest), "cat-file", "-e", f"{sha}^{{commit}}"],
            capture_output=True, env=env, check=False,
        )
        assert proc.returncode == 0, f"commit {sha} missing after fetch"
    # The checkout step (as _build_db drives it) under the strict variant.
    assert cvefix_walk._run_git(["-C", str(dest), "checkout", "-q", parent], 30)
    assert (dest / "a.py").read_text() == "x = 1\n"
    assert cvefix_walk._run_git(["-C", str(dest), "checkout", "-q", fix], 30)
    assert (dest / "a.py").read_text() == "x = 2\n"


class TestNoMachineSpecificDefaults:
    """The corpus CLIs must not carry one host's /data/corpus layout
    as repo defaults — paths are required, refused loudly if absent."""

    def test_walk_cli_requires_paths(self, capsys):
        import pytest as _pytest

        from core.dataflow import cvefix_walk

        with _pytest.raises(SystemExit) as exc:
            cvefix_walk.main([])
        assert exc.value.code == 2
        assert "required" in capsys.readouterr().err

    def test_no_data_corpus_literals(self):
        root = Path(__file__).resolve().parents[1]
        for name in ("cvefix_walk.py", "cvefix_bridge.py",
                     "trust_corpus_report.py"):
            src = (root / name).read_text(encoding="utf-8")
            for line in src.splitlines():
                stripped = line.strip()
                if stripped.startswith("#"):
                    continue
                assert "/data/corpus" not in line, (name, line)


def test_process_pair_scratch_dirs_are_disjoint(monkeypatch, tmp_path: Path):
    """Two invocations sharing a work dir must never share clone/DB
    paths — the fixed subpath names let concurrent walkers interleave
    build state and persist wrong-commit counts as normal rows."""
    seen: list = []

    def fake_fetch(url, fix_hash, dest, timeout):
        seen.append(dest)
        return False  # stop early; only the path layout is under test

    monkeypatch.setattr(cvefix_walk, "_fetch_pair", fake_fetch)
    pair = CveFixPair("CVE-X", "CWE-89", "https://github.com/o/r", "Python",
                      "fX", "pX")
    _process_pair(pair, work_dir=tmp_path)
    _process_pair(pair, work_dir=tmp_path)
    assert len(seen) == 2
    assert seen[0] != seen[1]
    for dest in seen:
        assert dest.parent.parent == tmp_path


def test_main_log_lane_escapes_and_bounds_hostile_text(monkeypatch, tmp_path, capsys):
    """The CLI's log chokepoint renders DB-sourced / exception text inert:
    escape sequences become literal escapes and long lines are elided."""
    hostile = "CVE-2024-1 \x1b]0;pwned\x07 " + "A" * 600

    def fake_walk(*args, **kwargs):
        kwargs["log"](hostile)
        return {}

    monkeypatch.setattr(cvefix_walk, "walk", fake_walk)
    monkeypatch.setattr(
        cvefix_walk.CodeQLTunables, "from_tuning",
        lambda overrides=None: cvefix_walk.CodeQLTunables(),
    )
    cvefix_walk.main([
        "--db", str(tmp_path / "db.sqlite"),
        "--results", str(tmp_path / "results.sqlite"),
        "--work-dir", str(tmp_path / "work"),
    ])
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out
    assert "\\x1b]0;pwned\\x07" in out
    assert "...[+" in out
