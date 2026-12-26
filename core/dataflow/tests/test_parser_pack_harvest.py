"""Tests for the parser-API pack harvester (WP6 vocab migration).

Hermetic throughout: git-repo harvesting runs against throwaway local
repos built in tmp_path (no network, no stubs needed — the strict
read-only git argv works on local objects), diff-dir harvesting against
fixture diffs written inline.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from core.testing.standalone_cli import run_standalone_cli
from core.dataflow.parser_pack_harvest import (
    PROVENANCE_CVE_FIX,
    PROVENANCE_LEGACY,
    HarvestSource,
    _dumps_pack,
    _extract_fix_functions,
    harvest,
    _harvest_diff_dir,
    _harvest_git_repo,
    load_pack,
    load_sources,
    main,
    _merge_results,
    _write_pack,
)

_FIX_DIFF = """\
diff --git a/lib/xmlparse.c b/lib/xmlparse.c
index 111..222 100644
--- a/lib/xmlparse.c
+++ b/lib/xmlparse.c
@@ -10,6 +10,8 @@ static void helperThing(int x)
 context
-old
+new
@@ -100,7 +100,7 @@ enum XML_Status XMLCALL XML_ParseBuffer(XML_Parser parser, int len)
 context
-bad
+good
diff --git a/README.md b/README.md
index 333..444 100644
--- a/README.md
+++ b/README.md
@@ -1,2 +1,2 @@ XML_NotAFunction(ignored)
-docs
+docs2
"""


# --- diff parsing ----------------------------------------------------------


def test_extract_fix_functions_from_hunk_headers():
    names = _extract_fix_functions(_FIX_DIFF)
    assert "XML_ParseBuffer" in names
    assert "helperThing" in names            # unfiltered at this layer


def test_extract_ignores_non_c_files():
    names = _extract_fix_functions(_FIX_DIFF)
    assert "XML_NotAFunction" not in names   # hunk in README.md


def test_extract_takes_last_call_like_identifier():
    diff = (
        "diff --git a/x.c b/x.c\n"
        "@@ -1,1 +1,1 @@ static int foo(struct bar *b, baz_t qux(void))\n"
        "-a\n+b\n"
    )
    # The context's *last* `name(` is the parameter here — precision is
    # delegated to the api_patterns filter, this layer just extracts.
    assert _extract_fix_functions(diff) == {"qux"}


def test_extract_handles_headerless_hunks():
    diff = "diff --git a/x.c b/x.c\n@@ -1,1 +1,1 @@\n-a\n+b\n"
    assert _extract_fix_functions(diff) == set()


# --- git-repo harvesting (hermetic local repo) ------------------------------


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True, capture_output=True, text=True,
        env={
            "PATH": "/usr/bin:/bin",
            "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t",
            "HOME": str(repo),
        },
    )


@pytest.fixture
def fix_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "expat"
    repo.mkdir()
    _git(repo, "init", "-q")
    src = repo / "xmlparse.c"
    src.write_text(
        "/* fixture parser */\n"
        "#include <stddef.h>\n"
        "\n"
        "enum XML_Status XML_ParseBuffer(XML_Parser p, int len) {\n"
        "    int y = 1;\n"
        "    int z = 2;\n"
        "    int w = 3;\n"
        "    int v = 4;\n"
        "    return y + z + w + v;\n"
        "}\n"
        "\n"
        "static int internalHelper(int x) {\n"
        "    int a = 1;\n"
        "    int b = 2;\n"
        "    int c = 3;\n"
        "    int d = 4;\n"
        "    return a + b + c + d + x;\n"
        "}\n"
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial import")
    # A security fix referencing a CVE, inside the public function.
    src.write_text(src.read_text().replace(
        "    return y + z + w + v;\n",
        "    if (len < 0) { return 0; }\n    return y + z + w + v;\n",
    ).replace(
        "    return a + b + c + d + x;\n",
        "    if (x < 0) { return 0; }\n    return a + b + c + d + x;\n",
    ))
    _git(repo, "add", "-A")
    _git(
        repo, "commit", "-q", "-m",
        "Fix out-of-bounds read (CVE-2099-12345)\n\nAlso hardens helper.",
    )
    # An unrelated commit that must not contribute.
    src.write_text(src.read_text() + "/* comment */\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "docs: add comment")
    return repo


def test_harvest_git_repo_extracts_public_api_with_cve(fix_repo: Path):
    source = HarvestSource(
        library="expat", api_patterns=("^XML_",), repo_dir=str(fix_repo),
    )
    result = _harvest_git_repo(source)
    assert result.errors == []
    assert result.commits_walked == 1
    assert result.names == {"XML_ParseBuffer": {"CVE-2099-12345"}}


def test_harvest_git_repo_filters_internal_helpers(fix_repo: Path):
    source = HarvestSource(
        library="expat", api_patterns=("^XML_",), repo_dir=str(fix_repo),
    )
    result = _harvest_git_repo(source)
    assert "internalHelper" not in result.names


def test_harvest_git_repo_missing_repo_reports_error(tmp_path: Path):
    source = HarvestSource(
        library="x", api_patterns=("^x",), repo_dir=str(tmp_path / "nope"),
    )
    result = _harvest_git_repo(source)
    assert result.names == {}
    assert result.errors


def test_harvest_git_repo_timeout_on_one_commit_does_not_abort(
    monkeypatch, tmp_path: Path,
):
    """One slow ``git show`` must be recorded per-commit (like the
    non-zero-exit paths) and the rest of the walk must still complete —
    a propagating TimeoutExpired would discard every finished commit."""
    import core.dataflow.parser_pack_harvest as pph

    slow_sha, good_sha = "a" * 40, "b" * 40

    def fake_run_git(args, *, allow_promisor_fetch: bool = False):
        from types import SimpleNamespace
        if "log" in args:
            return SimpleNamespace(
                returncode=0, stdout=f"{slow_sha}\n{good_sha}\n", stderr="",
            )
        if "-s" in args:  # commit-message read
            return SimpleNamespace(
                returncode=0, stdout="fix parser bug (CVE-2099-12345)",
                stderr="",
            )
        # Full-diff read.
        if args[-1] == slow_sha:
            raise subprocess.TimeoutExpired(cmd=args, timeout=60)
        return SimpleNamespace(returncode=0, stdout=_FIX_DIFF, stderr="")

    monkeypatch.setattr(pph, "_run_git", fake_run_git)
    source = HarvestSource(
        library="expat", api_patterns=("^XML_",), repo_dir=str(tmp_path),
    )
    result = _harvest_git_repo(source)
    # The slow commit is an error entry; the good one still harvested.
    assert result.commits_walked == 1
    assert any("timed out" in e for e in result.errors)
    assert "XML_ParseBuffer" in result.names


def test_harvest_git_repo_log_timeout_recorded_not_raised(
    monkeypatch, tmp_path: Path,
):
    """A timed-out ``git log`` yields an errored (empty) result for
    this source so a multi-source harvest keeps going."""
    import core.dataflow.parser_pack_harvest as pph

    def fake_run_git(args, *, allow_promisor_fetch: bool = False):
        raise subprocess.TimeoutExpired(cmd=args, timeout=60)

    monkeypatch.setattr(pph, "_run_git", fake_run_git)
    source = HarvestSource(
        library="expat", api_patterns=("^XML_",), repo_dir=str(tmp_path),
    )
    result = _harvest_git_repo(source)
    assert result.commits_walked == 0
    assert result.names == {}
    assert any("timed out" in e for e in result.errors)


def test_run_git_retains_a_bounded_marked_prefix(
    monkeypatch, tmp_path: Path,
):
    """The clone is untrusted, so ``git show`` output size is attacker-
    chosen: ``_run_git`` must retain only a byte-bounded prefix with an
    explicit truncation marker, never buffer the whole stream."""
    import core.dataflow.parser_pack_harvest as pph

    repo = tmp_path / "bigrepo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "big.txt").write_text("x" * 200_000)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "big blob")
    # raising=False: the constant is part of the bounded-capture fix —
    # on a pre-fix tree the setattr still succeeds and the unbounded
    # capture makes the assertions below fail rather than error.
    monkeypatch.setattr(pph, "_GIT_CAPTURE_BYTES", 4096, raising=False)
    proc = pph._run_git(["-C", str(repo), "show", "HEAD:big.txt"])
    assert proc.returncode == 0
    assert "capture truncated at 4096 bytes" in proc.stdout
    # Bounded prefix + one marker line — nothing like the 200 kB blob.
    assert len(proc.stdout.encode("utf-8")) <= 4096 + 100
    # The clip fact also rides the result OUT OF BAND: the in-band
    # marker sits in a repo-controlled stream (forgeable), so any
    # consumer of the fact must read it off the result object.
    from core.sandbox import capture_truncated
    assert capture_truncated(proc) == (True, False)


def test_harvest_dispatch_requires_an_input():
    result = harvest(HarvestSource(library="x", api_patterns=("^x",)))
    assert result.errors


# --- diff-dir harvesting ----------------------------------------------------


def test_harvest_diff_dir_cve_from_filename(tmp_path: Path):
    (tmp_path / "CVE-2099-11111.diff").write_text(_FIX_DIFF)
    source = HarvestSource(
        library="expat", api_patterns=("^XML_",), diff_dir=str(tmp_path),
    )
    result = _harvest_diff_dir(source)
    assert result.names == {"XML_ParseBuffer": {"CVE-2099-11111"}}


def test_harvest_diff_dir_cve_from_sidecar(tmp_path: Path):
    (tmp_path / "fix1.patch").write_text(_FIX_DIFF)
    (tmp_path / "fix1.json").write_text(
        json.dumps({"cve_id": "CVE-2099-22222"})
    )
    source = HarvestSource(
        library="expat", api_patterns=("^XML_",), diff_dir=str(tmp_path),
    )
    result = _harvest_diff_dir(source)
    assert result.names["XML_ParseBuffer"] == {"CVE-2099-22222"}


def test_harvest_diff_dir_without_cve_id_still_harvests(tmp_path: Path):
    (tmp_path / "unlabeled.diff").write_text(_FIX_DIFF)
    source = HarvestSource(
        library="expat", api_patterns=("^XML_",), diff_dir=str(tmp_path),
    )
    result = _harvest_diff_dir(source)
    assert result.names == {"XML_ParseBuffer": set()}


# --- sources config ---------------------------------------------------------


def test_load_sources_roundtrip(tmp_path: Path):
    cfg = tmp_path / "sources.json"
    cfg.write_text(json.dumps({"sources": [
        {"library": "expat", "api_patterns": ["^XML_"],
         "clone_url": "https://example.invalid/expat.git"},
    ]}))
    sources = load_sources(cfg)
    assert len(sources) == 1
    assert sources[0].library == "expat"
    assert sources[0].compiled_patterns()[0].search("XML_Parse")


def test_load_sources_rejects_incomplete_entries(tmp_path: Path):
    cfg = tmp_path / "sources.json"
    cfg.write_text(json.dumps({"sources": [{"library": "x"}]}))
    with pytest.raises(ValueError):
        load_sources(cfg)


def test_shipped_sources_config_loads():
    from core.dataflow.parser_pack_harvest import DEFAULT_SOURCES_PATH
    sources = load_sources(DEFAULT_SOURCES_PATH)
    libs = {s.library for s in sources}
    assert {"expat", "libxml2", "zlib", "zstd"} <= libs
    for s in sources:
        assert s.clone_url, s.library
        s.compiled_patterns()  # every pattern must compile


# --- pack merge (additive-only) ----------------------------------------------


def _result(library: str, names: dict) -> object:
    from core.dataflow.parser_pack_harvest import HarvestResult
    r = HarvestResult(library=library)
    for n, cves in names.items():
        r.add(n, set(cves))
    return r


def test_merge_is_additive_only():
    pack = {"entries": [
        {"name": "TIFFOpen", "library": "libtiff",
         "provenance": [PROVENANCE_LEGACY], "cves": []},
    ]}
    merged = _merge_results(pack, [_result("expat", {"XML_GetBuffer": {"CVE-2099-1"}})])
    names = {e["name"] for e in merged["entries"]}
    # A harvest that saw nothing for libtiff must not drop the entry.
    assert names == {"TIFFOpen", "XML_GetBuffer"}


def test_merge_corroborates_legacy_entry():
    pack = {"entries": [
        {"name": "XML_ParseBuffer", "library": "expat",
         "provenance": [PROVENANCE_LEGACY], "cves": []},
    ]}
    merged = _merge_results(
        pack, [_result("expat", {"XML_ParseBuffer": {"CVE-2015-1283"}})],
    )
    (entry,) = merged["entries"]
    assert entry["provenance"] == sorted(
        [PROVENANCE_CVE_FIX, PROVENANCE_LEGACY]
    )
    assert entry["cves"] == ["CVE-2015-1283"]


def test_merge_output_deterministic():
    pack = {"entries": []}
    results = [
        _result("zlib", {"inflateInit2": {"CVE-2099-2"}}),
        _result("expat", {"XML_GetBuffer": {"CVE-2099-1"}}),
    ]
    a = _dumps_pack(_merge_results(pack, results))
    b = _dumps_pack(_merge_results(pack, list(reversed(results))))
    assert a == b


def test_merge_drops_malformed_existing_names():
    pack = {"entries": [
        {"name": "not a name!", "library": "x", "provenance": [], "cves": []},
        {"name": "fine_name", "library": "x", "provenance": [], "cves": []},
    ]}
    merged = _merge_results(pack, [])
    assert {e["name"] for e in merged["entries"]} == {"fine_name"}


def test_load_pack_skeleton_when_missing(tmp_path: Path):
    pack = load_pack(tmp_path / "nope.json")
    assert pack["pack"] == "parser_apis"
    assert pack["entries"] == []


def test_write_pack_roundtrip(tmp_path: Path):
    path = tmp_path / "sub" / "p.json"
    pack = load_pack(path)
    pack["entries"] = [{
        "name": "XML_GetBuffer", "library": "expat",
        "provenance": [PROVENANCE_CVE_FIX], "cves": ["CVE-2099-1"],
    }]
    _write_pack(pack, path)
    again = load_pack(path)
    assert again["entries"] == pack["entries"]
    assert list(tmp_path.glob("sub/*.tmp")) == []  # no droppings


# --- CLI ---------------------------------------------------------------------


def test_main_dry_run_diff_dir(tmp_path: Path, capsys):
    diffs = tmp_path / "diffs"
    diffs.mkdir()
    (diffs / "CVE-2099-33333.diff").write_text(_FIX_DIFF)
    cfg = tmp_path / "sources.json"
    cfg.write_text(json.dumps({"sources": [
        {"library": "expat", "api_patterns": ["^XML_"],
         "diff_dir": str(diffs)},
    ]}))
    pack_path = tmp_path / "pack.json"
    rc = main([
        "--sources", str(cfg), "--pack", str(pack_path), "--dry-run",
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["entries"][0]["name"] == "XML_ParseBuffer"
    assert not pack_path.exists()  # dry-run never writes


def test_main_writes_pack(tmp_path: Path):
    diffs = tmp_path / "diffs"
    diffs.mkdir()
    (diffs / "CVE-2099-44444.diff").write_text(_FIX_DIFF)
    cfg = tmp_path / "sources.json"
    cfg.write_text(json.dumps({"sources": [
        {"library": "expat", "api_patterns": ["^XML_"],
         "diff_dir": str(diffs)},
    ]}))
    pack_path = tmp_path / "pack.json"
    rc = main(["--sources", str(cfg), "--pack", str(pack_path)])
    assert rc == 0
    pack = json.loads(pack_path.read_text())
    assert {e["name"] for e in pack["entries"]} == {"XML_ParseBuffer"}


def test_main_bad_sources_config(tmp_path: Path):
    assert main(["--sources", str(tmp_path / "nope.json")]) == 2


def test_shim_bootstraps_via_raptor_dir(tmp_path: Path):
    """The CLI shim's sys.path bootstrap is the RAPTOR_DIR hard lookup
    (launcher contract, same as its siblings) — provide it the way the
    launcher would, pointing at THIS checkout."""
    import os
    import sys

    repo_root = Path(__file__).resolve().parents[3]
    shim = repo_root / "core" / "dataflow" / "scripts" / "parser-pack-harvest"
    diffs = tmp_path / "diffs"
    diffs.mkdir()
    (diffs / "CVE-2099-55555.diff").write_text(_FIX_DIFF)
    cfg = tmp_path / "sources.json"
    cfg.write_text(json.dumps({"sources": [
        {"library": "expat", "api_patterns": ["^XML_"],
         "diff_dir": str(diffs)},
    ]}))
    env = dict(os.environ)
    env["RAPTOR_DIR"] = str(repo_root)
    env["_RAPTOR_TRUSTED"] = "1"
    proc = run_standalone_cli(
        [sys.executable, str(shim),
         "--sources", str(cfg), "--pack", str(tmp_path / "pack.json"),
         "--dry-run"],
        capture_output=True, text=True, env=env,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert {e["name"] for e in out["entries"]} == {"XML_ParseBuffer"}


class TestPackWriteLock:
    """write_pack's atomic rename protects torn files, not lost
    updates: two interleaved load→merge→write cycles kept only the
    later writer's names. The read-merge-write cycle must be
    single-writer across processes."""

    def test_lock_excludes_concurrent_lockers(self, tmp_path):
        import subprocess
        import sys
        from core.dataflow.parser_pack_harvest import _pack_write_lock

        pack = tmp_path / "pack.json"
        probe = (
            "import fcntl, sys\n"
            f"fh = open({str(pack) + '.lock'!r}, 'a')\n"
            "try:\n"
            "    fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
            "except BlockingIOError:\n"
            "    sys.exit(42)\n"
            "sys.exit(0)\n"
        )
        with _pack_write_lock(pack):
            r = subprocess.run([sys.executable, "-c", probe],
                               capture_output=True, check=False)
            assert r.returncode == 42, r.stderr
        r = subprocess.run([sys.executable, "-c", probe],
                           capture_output=True, check=False)
        assert r.returncode == 0, r.stderr

    def test_main_merge_cycle_runs_under_the_lock(self, tmp_path, monkeypatch):
        """Wiring: load_pack must only ever run while this process
        holds the pack lock."""
        import json
        from core.dataflow import parser_pack_harvest as pph

        pack = tmp_path / "pack.json"
        sources = tmp_path / "sources.json"
        sources.write_text(json.dumps({"sources": []}))
        held: list = []
        real_lock = pph._pack_write_lock

        class _Recorder:
            def __init__(self, path):
                self._cm = real_lock(path)

            def __enter__(self):
                held.append(True)
                return self._cm.__enter__()

            def __exit__(self, *exc):
                held.pop()
                return self._cm.__exit__(*exc)

        monkeypatch.setattr(pph, "_pack_write_lock", _Recorder)
        real_load = pph.load_pack

        def checked_load(path):
            assert held, "load_pack ran without the pack lock"
            return real_load(path)

        monkeypatch.setattr(pph, "load_pack", checked_load)
        rv = pph.main(["--sources", str(sources), "--pack", str(pack),
                       "--dry-run"])
        assert rv == 0
