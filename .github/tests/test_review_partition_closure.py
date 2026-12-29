"""Check review partitions and the disposition of prior findings.

Partition checks cover missing and overlapping claims, dead map tokens and
files changed since the base. They use file lists or local Git repositories.
Carry checks use temporary Markdown records for prior rows, missing findings,
deferrals, duplicate claims, ownership and references. They also cover heading
and table variations, counted advisories and the generated carry skeleton.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / ".github" / "scripts" / "review_partition_closure.py"

FILES = [
    "core/parser/lex.py",
    "core/parser/tests/test_lex.py",
    "core/trajectories/store.py",
    "core/trajectories/types.py",
    "libexec/tool-run",
    "test/data/corpus.txt",
    "vendored/kit/skip.py",
]

CLEAN_MAP = """# unit map
U1: core/parser/ core/trajectories/
U2: libexec/ test/
"""


def _fixture(tmp_path: Path, map_text: str = CLEAN_MAP,
             files: list[str] | None = None,
             changed: list[str] | None = None) -> list[str]:
    (tmp_path / "map.txt").write_text(map_text)
    (tmp_path / "files.txt").write_text("\n".join(files or FILES) + "\n")
    args = [
        sys.executable, str(SCRIPT),
        "--map", str(tmp_path / "map.txt"),
        "--files-from", str(tmp_path / "files.txt"),
        "--exclude", "vendored/*",
    ]
    if changed is not None:
        (tmp_path / "changed.txt").write_text("\n".join(changed) + "\n")
        args += ["--changed-from", str(tmp_path / "changed.txt")]
    return args


def _run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, check=False)


def test_clean_partition_passes(tmp_path):
    res = _run(_fixture(tmp_path))
    assert res.returncode == 0, res.stdout + res.stderr
    assert "PARTITION CLEAN" in res.stdout


def test_shed_directory_fails(tmp_path):
    # Hole shape: the compressed unit label loses a small dir's files.
    shed = CLEAN_MAP.replace(" core/trajectories/", "")
    res = _run(_fixture(tmp_path, map_text=shed))
    assert res.returncode == 1
    assert "UNCLAIMED: core/trajectories/store.py" in res.stdout
    assert "UNCLAIMED: core/trajectories/types.py" in res.stdout
    assert "core/trajectories" in res.stdout.split("UNCLAIMED by top-2 dirs")[1]


def test_changed_unclaimed_file_fails(tmp_path):
    # Hole shape: a file changed since the previous review base has no owner.
    shed = CLEAN_MAP.replace(" core/trajectories/", "")
    res = _run(_fixture(tmp_path, map_text=shed,
                        changed=["core/trajectories/store.py"]))
    assert res.returncode == 1
    assert (
        "CHANGED-UNCLAIMED: core/trajectories/store.py changed since base"
        in res.stdout
    )


def test_changed_claimed_files_are_flagged_for_review(tmp_path):
    res = _run(_fixture(
        tmp_path, changed=["core/parser/lex.py", "libexec/tool-run"],
    ))
    assert res.returncode == 0, res.stdout + res.stderr
    assert "REVIEW U1\tcore/parser/lex.py" in res.stdout
    assert "REVIEW U2\tlibexec/tool-run" in res.stdout


def test_changed_deleted_file_is_informational(tmp_path):
    res = _run(_fixture(tmp_path, changed=["core/parser/removed.py"]))
    assert res.returncode == 0, res.stdout + res.stderr
    assert "not in reviewable set" in res.stdout


def test_dead_map_token_fails(tmp_path):
    # A blanket carry enumerating a vanished dir must not pass silently.
    res = _run(_fixture(tmp_path, map_text=CLEAN_MAP + "U3: core/gone/\n"))
    assert res.returncode == 1
    assert "DEAD TOKEN: unit U3 token 'core/gone/'" in res.stdout


def test_multi_claim_fails(tmp_path):
    res = _run(_fixture(
        tmp_path, map_text=CLEAN_MAP + "U3: core/trajectories/store.py\n",
    ))
    assert res.returncode == 1
    assert "MULTI-CLAIMED: core/trajectories/store.py owned by U1, U3" in res.stdout


def test_same_unit_overlap_is_not_a_conflict(tmp_path):
    doubled = CLEAN_MAP + "U1: core/parser/lex.py\n"
    res = _run(_fixture(tmp_path, map_text=doubled))
    assert res.returncode == 0, res.stdout + res.stderr


def test_exclude_removes_subtree_from_universe(tmp_path):
    # vendored/ is excluded in every case above; without the exclude the
    # unclaimed vendored file must fail the gate.
    _fixture(tmp_path)
    res = _run([
        sys.executable, str(SCRIPT),
        "--map", str(tmp_path / "map.txt"),
        "--files-from", str(tmp_path / "files.txt"),
    ])
    assert res.returncode == 1
    assert "UNCLAIMED: vendored/kit/skip.py" in res.stdout


def test_glob_and_exact_tokens(tmp_path):
    map_text = (
        "U1: core/parser/*.py core/parser/tests/*.py core/trajectories/\n"
        "U2: libexec/tool-run test/data/corpus.txt\n"
    )
    res = _run(_fixture(tmp_path, map_text=map_text))
    assert res.returncode == 0, res.stdout + res.stderr


def test_claims_out_writes_ownership_table(tmp_path):
    args = _fixture(tmp_path) + ["--claims-out", str(tmp_path / "claims.tsv")]
    res = _run(args)
    assert res.returncode == 0
    table = (tmp_path / "claims.tsv").read_text()
    assert "core/trajectories/store.py\tU1" in table
    assert "libexec/tool-run\tU2" in table


def test_malformed_map_is_usage_error(tmp_path):
    res = _run(_fixture(tmp_path, map_text="just some words\n"))
    assert res.returncode != 0
    assert "expected 'UNIT: token ...'" in res.stderr


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_git_mode_ls_files_and_changed_since(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
           "-C", str(repo)]
    subprocess.run([*git, "init", "-q"], check=True)
    (repo / "core").mkdir()
    (repo / "core" / "a.py").write_text("a\n")
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-qm", "base"], check=True)
    base = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True,
                          text=True, check=True).stdout.strip()
    (repo / "orphan").mkdir()
    (repo / "orphan" / "b.py").write_text("b\n")
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-qm", "change"], check=True)

    (tmp_path / "map.txt").write_text("U1: core/\nU2: orphan/\n")
    res = _run([
        sys.executable, str(SCRIPT), "--map", str(tmp_path / "map.txt"),
        "--tree", str(repo), "--changed-since", base,
    ])
    assert res.returncode == 0, res.stdout + res.stderr
    assert "REVIEW U2\torphan/b.py" in res.stdout

    # The drop shape end-to-end: the changed dir falls out of the map.
    (tmp_path / "map.txt").write_text("U1: core/\n")
    res = _run([
        sys.executable, str(SCRIPT), "--map", str(tmp_path / "map.txt"),
        "--tree", str(repo), "--changed-since", base,
    ])
    assert res.returncode == 1
    assert "CHANGED-UNCLAIMED: orphan/b.py" in res.stdout



def test_git_paths_preserve_names_and_changed_ownership(tmp_path, capsys):
    import importlib.util
    import os
    from unittest.mock import patch

    from core.testing.gitrepo import git_run, init_scratch_repo, supports_non_utf8_filenames

    spec = importlib.util.spec_from_file_location("partition_gate_under_test", SCRIPT)
    gate = importlib.util.module_from_spec(spec)
    with patch.object(sys, "path", sys.path.copy()):
        spec.loader.exec_module(gate)
    repo = init_scratch_repo(tmp_path)
    expected = ["core/café.py", "core/line\nname.py", "core/tab\tname.py",
                'core/quote"name.py', "core/space name.py"]
    if os.name == "posix" and supports_non_utf8_filenames(repo):
        expected.append("core/" + os.fsdecode(b"raw-\xff.py"))
    for rel in expected + ["vendored/café.py"]:
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("before = 1\n")
    git_run(repo, "add", "-A")
    git_run(repo, "commit", "-qm", "base")
    base = git_run(repo, "rev-parse", "HEAD")
    for rel in expected:
        (repo / rel).write_text("after = 2\n")
    unit_map = tmp_path / "map.txt"
    unit_map.write_text("U1: core/\n")
    claims = tmp_path / "claims.tsv"
    args = ["--map", str(unit_map), "--tree", str(repo),
            "--changed-since", base, "--exclude", "vendored/*",
            "--claims-out", str(claims)]
    for quote_path in ("true", "false"):
        git_run(repo, "config", "core.quotePath", quote_path)
        assert set(gate.git_paths(str(repo), "ls-files")) == set(
            expected + ["vendored/café.py"])
        assert set(gate.git_paths(str(repo), "diff", "--name-only", base)) == set(expected)
        assert gate.main(args) == 0
        output = capsys.readouterr().out
        for rel in expected:
            displayed = rel.encode("utf-8", errors="backslashreplace").decode("utf-8")
            assert f"REVIEW U1\t{displayed}" in output
            assert os.fsencode(rel) + b"\tU1\n" in claims.read_bytes()
        assert f"reviewable {len(expected)} (excluded 1)" in output
        unit_map.write_text("U1: core/\nU2: core/*.py\n")
        assert gate.main(args) == 1
        assert "MULTI-CLAIMED:" in capsys.readouterr().out
        unit_map.write_text("U1: core/\n")
    # Removing the directory claim must still fail for changed unusual paths.
    unit_map.write_text("U1: core/space*\n")
    assert gate.main(args) == 1
    assert "CHANGED-UNCLAIMED: core/café.py" in capsys.readouterr().out



def test_partition_paths_decode_raw_git_names_without_creating_them(tmp_path, monkeypatch):
    import importlib.util
    import subprocess
    from unittest.mock import patch

    from core.testing.module_bindings import patch_module_attribute

    spec = importlib.util.spec_from_file_location("partition_raw_names", SCRIPT)
    gate = importlib.util.module_from_spec(spec)
    with patch.object(sys, "path", sys.path.copy()):
        spec.loader.exec_module(gate)
    raw = b"core/raw-\xff.py\0core/line\nname.py\0"
    patch_module_attribute(monkeypatch, gate, "subprocess", "run",
                           lambda *a, **kw: subprocess.CompletedProcess(["git"], 0, stdout=raw, stderr=b""))
    expected = [item.decode("utf-8", "surrogateescape") for item in raw.split(b"\0") if item]
    assert gate.git_paths(str(tmp_path), "ls-files") == expected
    assert gate.git_paths(str(tmp_path), "diff", "--name-only", "HEAD") == expected


# Carry reconciliation uses its own argument builder and required evidence.
CARRY_SCRIPT = REPO_ROOT / ".github" / "scripts" / "review_carry_recon.py"

FINDINGS_U01 = """# U01 findings

### [P1][CONFIRMED] parser drops rows on tab-separated input
- File: pkg/parser.py
### [P3][CONFIRMED] log line interpolates unsanitised name
- File: pkg/log.py
"""

FINDINGS_U02 = """# U02 findings

### [P2][CONFIRMED] cache key ignores namespace
- File: pkg/cache.py
"""

PRIOR_KO = """# KNOWN-OPEN (previous cycle)

## A. Landed fixes (regression-check)

- old fix set alpha — regression-check.
- old fix set beta — regression-check.

## G. Historical

- adjudicated out at prep.
"""

NOTES = """# series NOTES

- FIXED: the parser row drop (diff 01).
- DEFERRED -> elsewhere: sibling stripper keeps its bespoke lexer.
- residual risks: none.
"""

# Line numbers of the universe items above (1-based, in-file):
#   findings: U01:3 [P1], U01:5 [P3], U02:3 [P2]
#   prior rows: A1, A2, G1 (exempt)
#   NOTES deferrals: line 4 (DEFERRED) and line 5 ("residual" spelling —
#   in the default vocabulary)
CLEAN_KO = """# KNOWN-OPEN (new cycle)

## A. Carries

- [src: prev:U01:3] parser drops rows — OPEN — owner U-next.
- [src: KO:A1+KO:A2] both landed sets — regression-check. [p1: 1]
- [src: NOTES:seriesx:4] bespoke lexer kept — OPEN — owner backlog. [p1: 2-3]
- [src: NOTES:seriesx:5] residual risks recorded as none — no carry.
- [src: HF:hotfixa] hotfix landed — regression-check.
- [agg: prev:U01:P3] [agg: prev:U02:P2] remaining headings — OPEN.
"""


def _write_fixture(tmp_path: Path) -> dict[str, Path]:
    findings = tmp_path / "findings"
    findings.mkdir()
    (findings / "U01.md").write_text(FINDINGS_U01)
    (findings / "U02.md").write_text(FINDINGS_U02)
    prior = tmp_path / "KNOWN-OPEN-prev.md"
    prior.write_text(PRIOR_KO)
    notes = tmp_path / "NOTES.md"
    notes.write_text(NOTES)
    ko = tmp_path / "KNOWN-OPEN.md"
    ko.write_text(CLEAN_KO)
    return {"findings": findings, "prior": prior, "notes": notes, "ko": ko}


def _run_carry(paths: dict[str, Path], *extra: str) -> subprocess.CompletedProcess:
    carry_args = [
        sys.executable, str(CARRY_SCRIPT),
        "--known-open", str(paths["ko"]),
        "--findings", f"prev={paths['findings']}",
        "--prior-known-open", f"KO={paths['prior']}",
        "--prior-exempt", "KO:G1",
        "--notes", f"seriesx={paths['notes']}",
        "--p1-count", "3",
        "--require-ref", "HF:hotfixa",
        *extra,
    ]
    return subprocess.run(carry_args, capture_output=True, text=True, check=False)


def test_fully_disposed_carry_is_clean(tmp_path):
    res = _run_carry(_write_fixture(tmp_path))
    assert res.returncode == 0, res.stdout + res.stderr
    assert "RECONCILIATION CLEAN" in res.stdout


def test_dropped_finding_heading_fails(tmp_path):
    # Leak shape: a prior unit's findings got no carry row at all.
    paths = _write_fixture(tmp_path)
    paths["ko"].write_text(CLEAN_KO.replace(" [agg: prev:U02:P2]", ""))
    res = _run_carry(paths)
    assert res.returncode == 1
    assert "DROP: finding prev:U02:3 [P2]" in res.stdout


def test_unmirrored_notes_deferral_fails(tmp_path):
    # Leak shape: a series NOTES deferral row never mirrored into the carry.
    paths = _write_fixture(tmp_path)
    paths["ko"].write_text(
        CLEAN_KO.replace("[src: NOTES:seriesx:4] ", "") ,
    )
    res = _run_carry(paths)
    assert res.returncode == 1
    assert "DROP: NOTES deferral seriesx:4 is unmirrored" in res.stdout


def test_dropped_prior_row_fails(tmp_path):
    paths = _write_fixture(tmp_path)
    paths["ko"].write_text(CLEAN_KO.replace("+KO:A2", ""))
    res = _run_carry(paths)
    assert res.returncode == 1
    assert "DROP: KO row A2 has no disposition" in res.stdout


def test_exempt_prior_row_needs_no_claim(tmp_path):
    # G1 is exempt in every case above; dropping the exemption must fail.
    paths = _write_fixture(tmp_path)
    carry_args = [
        sys.executable, str(CARRY_SCRIPT),
        "--known-open", str(paths["ko"]),
        "--prior-known-open", f"KO={paths['prior']}",
        "--findings", f"prev={paths['findings']}",
        "--notes", f"seriesx={paths['notes']}",
        "--p1-count", "3",
        "--require-ref", "HF:hotfixa",
    ]
    res = subprocess.run(carry_args, capture_output=True, text=True, check=False)
    assert res.returncode == 1
    assert "DROP: KO row G1" in res.stdout


def test_double_claim_fails(tmp_path):
    paths = _write_fixture(tmp_path)
    paths["ko"].write_text(CLEAN_KO + "- [src: prev:U01:3] claimed again.\n")
    res = _run_carry(paths)
    assert res.returncode == 1
    assert "finding prev:U01:3 explicitly claimed 2x" in res.stdout


def test_double_aggregate_fails(tmp_path):
    paths = _write_fixture(tmp_path)
    paths["ko"].write_text(CLEAN_KO + "- [agg: prev:U02:P2] second aggregate.\n")
    res = _run_carry(paths)
    assert res.returncode == 1
    assert "covered by 2 aggregates" in res.stdout


def test_unknown_reference_fails(tmp_path):
    paths = _write_fixture(tmp_path)
    paths["ko"].write_text(CLEAN_KO + "- [src: prev:U99:1] phantom unit.\n")
    res = _run_carry(paths)
    assert res.returncode == 1
    assert "unknown finding prev:U99:1" in res.stdout


def test_p1_ownership_hole_fails(tmp_path):
    paths = _write_fixture(tmp_path)
    paths["ko"].write_text(CLEAN_KO.replace(" [p1: 2-3]", " [p1: 2]"))
    res = _run_carry(paths)
    assert res.returncode == 1
    assert "P1 #3 claimed 0x" in res.stdout


def test_missing_required_ref_fails(tmp_path):
    paths = _write_fixture(tmp_path)
    paths["ko"].write_text(CLEAN_KO.replace("[src: HF:hotfixa] ", ""))
    res = _run_carry(paths)
    assert res.returncode == 1
    assert "required ref 'HF:hotfixa' unreferenced" in res.stdout


def test_claims_outside_bullet_rows_are_inert(tmp_path):
    # Prose documenting the row format must not satisfy (or double) a claim.
    paths = _write_fixture(tmp_path)
    paths["ko"].write_text(
        "Row format doc: [src: prev:U01:3] tokens look like this.\n\n" + CLEAN_KO
    )
    res = _run_carry(paths)
    assert res.returncode == 0, res.stdout + res.stderr


def test_emit_stubs_generates_carry_skeleton(tmp_path):
    # Bootstrap mode: no KNOWN-OPEN yet -> one paste-ready stub per item.
    paths = _write_fixture(tmp_path)
    paths["ko"].unlink()
    res = _run_carry(paths, "--emit-stubs")
    assert res.returncode == 1
    for stub in (
        "- [src: prev:U01:3] [P1] [CONFIRMED] parser drops rows on tab-separated input",
        "- [src: KO:A1]",
        "- [src: NOTES:seriesx:4] DEFERRED -> elsewhere",
        "- [p1: 1]",
        "- [src: HF:hotfixa]",
    ):
        assert stub in res.stdout, res.stdout


def test_whitespace_drifted_headings_still_join_universe(tmp_path):
    # Leak shape: heading whitespace drift (double space, NBSP) must not
    # silently remove a finding from the universe — undisposed, it must DROP.
    paths = _write_fixture(tmp_path)
    (paths["findings"] / "U03.md").write_text(
        "###  [P1][CONFIRMED] double-space heading\n"
        "###\u00a0[P2][CONFIRMED] nbsp heading\n"
    )
    res = _run_carry(paths)
    assert res.returncode == 1
    assert "DROP: finding prev:U03:1 [P1]" in res.stdout
    assert "DROP: finding prev:U03:2 [P2]" in res.stdout


def test_lowercase_deferral_spelling_joins_universe(tmp_path):
    # Leak shape: 'Deferred:' spelling must not escape the case-insensitive
    # default deferral detector — unmirrored, it must DROP.
    paths = _write_fixture(tmp_path)
    paths["notes"].write_text(
        NOTES + "- Deferred: lowercase spelling, sibling lane keeps its parser.\n"
    )
    res = _run_carry(paths)
    assert res.returncode == 1
    assert "DROP: NOTES deferral seriesx:6 is unmirrored" in res.stdout


def test_table_deferral_emits_counted_advisory(tmp_path):
    # Blind spot made loud: deferral-shaped text outside top-level '- ' rows
    # (tables, prose) is not enforced, but must surface as a counted warning
    # — and enforced bullet rows must not inflate the count.
    paths = _write_fixture(tmp_path)
    paths["notes"].write_text(NOTES + "| #9 | DEFERRED to sibling lane | table row |\n")
    res = _run_carry(paths)
    assert res.returncode == 0, res.stdout + res.stderr
    assert (
        "warning: NOTES seriesx: --notes-pattern matched 1 non-bullet line(s)"
        in res.stdout
    )


def test_missing_known_open_without_stub_mode_is_usage_error(tmp_path):
    paths = _write_fixture(tmp_path)
    paths["ko"].unlink()
    res = _run_carry(paths)
    assert res.returncode != 0
    assert "does not exist" in res.stderr


def test_zero_space_heading_joins_universe(tmp_path):
    # Leak shape: a zero-whitespace ###[P1] heading — one char
    # outside the whitespace-drift coverage above — must join the
    # universe; undisposed, it must DROP instead of silently leaving
    # the carry.
    paths = _write_fixture(tmp_path)
    (paths["findings"] / "U04.md").write_text(
        "###[P1][CONFIRMED] zero-space heading with P1 content\n"
    )
    res = _run_carry(paths)
    assert res.returncode == 1
    assert "DROP: finding prev:U04:1 [P1]" in res.stdout


def test_heading_like_lines_emit_counted_advisory(tmp_path):
    # The NEXT drift spelling (wrong hash count, stray chars before
    # the bracket) is not enforced but must surface as a counted
    # warning, never vanish; well-formed headings must not inflate it.
    paths = _write_fixture(tmp_path)
    (paths["findings"] / "U05.md").write_text(
        "## [P1] two-hash heading\n"
        "#### [P2] four-hash sub-heading\n"
        "###x[P3] stray char\n"
        "### [P4][CONFIRMED] well-formed, enforced\n"
    )
    res = _run_carry(paths, "--emit-stubs")
    assert "warning: findings prev:U05: 3 heading-like line(s)" in res.stdout
    # the well-formed one is enforced (undisposed => reported), not advisory
    assert "DROP: finding prev:U05:4 [P4]" in res.stdout


def test_residual_risks_section_rows_join_universe(tmp_path):
    # The program's majority deferral spelling: a "## Residual risks"
    # section whose rows carry NO deferral word. By-placement rows
    # must join the universe — unmirrored, they must DROP — and a
    # later non-residual section must end the by-placement scope.
    paths = _write_fixture(tmp_path)
    paths["notes"].write_text(
        NOTES
        + "\n## Residual risks\n\n"
        + "- extract_imports' string-constant arm stays bespoke.\n"
        + "\n### per-lane\n\n"
        + "- the fnmatch '*' crosses '/' in map globs.\n"
        + "\n## Validation\n\n"
        + "- suite green on the composed tree.\n"
    )
    res = _run_carry(paths)
    assert res.returncode == 1
    assert "DROP: NOTES deferral seriesx:9 is unmirrored" in res.stdout
    assert "DROP: NOTES deferral seriesx:13 is unmirrored" in res.stdout
    # the row under "## Validation" is outside the by-placement scope
    assert "seriesx:17" not in res.stdout


def test_observed_deferral_spellings_join_universe(tmp_path):
    # Real spellings from this program's series NOTES that carry no
    # "defer" token: each must join the default vocabulary.
    paths = _write_fixture(tmp_path)
    paths["notes"].write_text(
        NOTES
        + "- Recorded, not fixed: the Rust token-tree residual.\n"
        + "- Left byte-identical; needs its own fix series.\n"
        + "- Follow-up candidate: the C/Go stripper migration.\n"
        + "- Out of this series' charter: sanitiser unification.\n"
    )
    res = _run_carry(paths)
    assert res.returncode == 1
    for lineno in (6, 7, 8, 9):
        assert f"DROP: NOTES deferral seriesx:{lineno} is unmirrored" in res.stdout, (
            lineno, res.stdout)


def test_zero_contribution_notes_warns(tmp_path):
    # A NOTES file yielding no universe rows is a visible vocabulary
    # gap, not a silent pass.
    paths = _write_fixture(tmp_path)
    paths["notes"].write_text("# series NOTES\n\n- FIXED: everything.\n")
    paths["ko"].write_text(
        CLEAN_KO
        .replace("- [src: NOTES:seriesx:4] bespoke lexer kept — OPEN — "
                 "owner backlog. [p1: 2-3]\n",
                 "- direct ownership rows kept. [p1: 2-3]\n")
        .replace("- [src: NOTES:seriesx:5] residual risks recorded as "
                 "none — no carry.\n", "")
    )
    res = _run_carry(paths)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "warning: NOTES seriesx: contributed ZERO deferral rows" in res.stdout


def test_tracka_annotation_rows_validate(tmp_path):
    # trackA:<ws>:<slug> tokens are annotation-grade mirrors: valid
    # spellings (workstream case-insensitive) claim nothing and pass;
    # a malformed workstream is a hard error, never silently unparsed.
    paths = _write_fixture(tmp_path)
    paths["ko"].write_text(
        CLEAN_KO
        + "- [src: trackA:E:defer-1] mirrored residual — OPEN — lane x.\n"
        + "- [src: trackA:b2:defer-tally] lower-case workstream — OPEN.\n"
    )
    res = _run_carry(paths)
    assert res.returncode == 0, res.stdout + res.stderr

    paths["ko"].write_text(
        CLEAN_KO + "- [src: trackA:Z9:defer-1] phantom workstream.\n"
    )
    res = _run_carry(paths)
    assert res.returncode == 1
    assert "bad trackA src 'trackA:Z9:defer-1'" in res.stdout
