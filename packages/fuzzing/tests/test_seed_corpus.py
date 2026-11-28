"""Tests for deterministic fuzzing seed corpus preparation."""

from pathlib import Path

import pytest

from packages.fuzzing.seed_corpus import (
    SeedCorpusOptions,
    prepare_builtin_seed_corpus,
    prepare_seed_corpus,
)


def test_prepare_seed_corpus_groups_supported_inputs_and_writes_manifest(tmp_path):
    source = tmp_path / "project"
    out = tmp_path / "seeds"
    (source / "tests" / "fixtures").mkdir(parents=True)
    (source / "examples").mkdir()
    (source / "tests" / "fixtures" / "case.json").write_text(
        '{"ok": true}\n', encoding="utf-8"
    )
    (source / "tests" / "fixtures" / "case.yaml").write_text(
        "ok: true\n", encoding="utf-8"
    )
    (source / "examples" / "case.xml").write_text("<root />\n", encoding="utf-8")
    (source / "examples" / "case.txt").write_text("hello\n", encoding="utf-8")
    (source / "examples" / "image.png").write_bytes(b"\x89PNG\r\n")

    manifest = prepare_seed_corpus(SeedCorpusOptions(source_dir=source, out_dir=out))

    assert manifest["seed_count"] == 5
    destinations = [seed["destination"] for seed in manifest["seeds"]]
    assert destinations == [
        "text/seed-0001.txt",
        "xml/seed-0001.xml",
        "binary/seed-0001.png",
        "json/seed-0001.json",
        "yaml/seed-0001.yaml",
    ]
    assert (out / "manifest.json").is_file()
    assert (out / "json" / "seed-0001.json").read_text(
        encoding="utf-8"
    ) == '{"ok": true}\n'
    assert manifest["seeds"][0]["sha256"]


def test_prepare_seed_corpus_planted_kind_dir_symlink_not_traversed(
    tmp_path, monkeypatch,
):
    """Belt-and-braces containment for the reset→write window: a kind
    directory symlink that survives into the write phase must never
    carry the mkdir + seed write outside out_dir (the exclusive
    create hardens only the final component; mkdir(parents=True)
    follows intermediate symlinks). The reset normally clears planted
    kind entries — stub it out to model a plant landing after it."""
    import packages.fuzzing.seed_corpus as sc

    attacker_dir = tmp_path / "attacker_dir"
    attacker_dir.mkdir()
    (attacker_dir / "keep").write_text("operator content\n")

    source = tmp_path / "project"
    (source / "examples").mkdir(parents=True)
    (source / "examples" / "case.json").write_text("{}\n", encoding="utf-8")

    out = tmp_path / "seeds"
    out.mkdir()
    (out / "json").symlink_to(attacker_dir)
    monkeypatch.setattr(sc, "_reset_generated_output", lambda _out: None)

    manifest = prepare_seed_corpus(
        SeedCorpusOptions(source_dir=source, out_dir=out))

    assert manifest["seed_count"] == 0
    assert any(
        "outside the output directory" in s["reason"]
        for s in manifest["skipped"]
    )
    assert (attacker_dir / "keep").read_text() == "operator content\n"
    assert not (attacker_dir / "seed-0001.json").exists()


def test_prepare_seed_corpus_skips_sensitive_and_uninteresting_files(tmp_path):
    source = tmp_path / "project"
    out = tmp_path / "seeds"
    source.mkdir()
    (source / ".env").write_text("API_KEY=not-copied\n", encoding="utf-8")
    (source / "id_rsa").write_text("private key\n", encoding="utf-8")
    (source / "client_secret.json").write_text("{}\n", encoding="utf-8")
    (source / "package-lock.json").write_text("{}\n", encoding="utf-8")
    (source / "main.py").write_text("print('not a seed')\n", encoding="utf-8")
    (source / "tests").mkdir()
    (source / "tests" / "valid.json").write_text("{}\n", encoding="utf-8")

    manifest = prepare_seed_corpus(SeedCorpusOptions(source_dir=source, out_dir=out))

    assert [seed["source"] for seed in manifest["seeds"]] == ["tests/valid.json"]
    skipped = {item["path"]: item["reason"] for item in manifest["skipped"]}
    assert skipped[".env"] == "sensitive filename"
    assert skipped["id_rsa"] == "sensitive filename"
    assert skipped["client_secret.json"] == "sensitive filename"
    assert skipped["package-lock.json"] == "lockfile"
    assert skipped["main.py"] == "unsupported file type"


def test_prepare_seed_corpus_skips_large_files_and_symlinks(tmp_path):
    source = tmp_path / "project"
    out = tmp_path / "seeds"
    source.mkdir()
    (source / "small.json").write_text("{}\n", encoding="utf-8")
    (source / "large.json").write_text("x" * 20, encoding="utf-8")
    target = source / "target.json"
    target.write_text("{}\n", encoding="utf-8")
    (source / "linked.json").symlink_to(target)

    manifest = prepare_seed_corpus(
        SeedCorpusOptions(source_dir=source, out_dir=out, max_file_size=10)
    )

    assert [seed["source"] for seed in manifest["seeds"]] == [
        "small.json",
        "target.json",
    ]
    skipped = {item["path"]: item["reason"] for item in manifest["skipped"]}
    assert skipped["large.json"] == "too large"
    assert "linked.json" not in skipped
    assert not (out / "json" / "seed-0003.json").exists()


def test_prepare_seed_corpus_can_include_lockfiles_when_requested(tmp_path):
    source = tmp_path / "project"
    out = tmp_path / "seeds"
    source.mkdir()
    (source / "package-lock.json").write_text("{}\n", encoding="utf-8")

    manifest = prepare_seed_corpus(
        SeedCorpusOptions(source_dir=source, out_dir=out, include_lockfiles=True)
    )

    assert [seed["source"] for seed in manifest["seeds"]] == ["package-lock.json"]


def test_prepare_seed_corpus_refuses_source_directory_as_output_without_deleting(tmp_path):
    source = tmp_path / "project"
    source.mkdir()
    (source / "seed.json").write_text("{}\n", encoding="utf-8")
    (source / "json").mkdir()
    operator_data = source / "json" / "operator-data.json"
    operator_data.write_text("do not delete\n", encoding="utf-8")

    with pytest.raises(ValueError, match="must not be the source directory"):
        prepare_seed_corpus(SeedCorpusOptions(source_dir=source, out_dir=source))

    assert operator_data.read_text(encoding="utf-8") == "do not delete\n"


def test_prepare_seed_corpus_refuses_output_ancestor_without_deleting(tmp_path):
    source = tmp_path / "workspace" / "project"
    out = tmp_path / "workspace"
    source.mkdir(parents=True)
    (source / "seed.json").write_text("{}\n", encoding="utf-8")
    (out / "json").mkdir()
    operator_data = out / "json" / "operator-data.json"
    operator_data.write_text("do not delete\n", encoding="utf-8")

    with pytest.raises(ValueError, match="must not be an ancestor"):
        prepare_seed_corpus(SeedCorpusOptions(source_dir=source, out_dir=out))

    assert operator_data.read_text(encoding="utf-8") == "do not delete\n"


def test_prepare_seed_corpus_refuses_dangerous_output_paths(tmp_path, monkeypatch):
    source = tmp_path / "project"
    source.mkdir()
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: fake_home)

    with pytest.raises(ValueError, match="too broad or dangerous"):
        prepare_seed_corpus(SeedCorpusOptions(source_dir=source, out_dir=fake_home))

    with pytest.raises(ValueError, match="too broad or dangerous"):
        prepare_seed_corpus(SeedCorpusOptions(source_dir=source, out_dir=Path(source.anchor)))


def test_prepare_seed_corpus_refuses_repository_root_output(tmp_path):
    source = tmp_path / "project"
    out = tmp_path / "repo"
    source.mkdir()
    out.mkdir()
    (out / ".git").mkdir()

    with pytest.raises(ValueError, match="repository root"):
        prepare_seed_corpus(SeedCorpusOptions(source_dir=source, out_dir=out))


def test_prepare_seed_corpus_ignores_output_directory_inside_source(tmp_path):
    source = tmp_path / "project"
    out = source / ".raptor" / "fuzz" / "seeds"
    source.mkdir()
    (source / "seed.json").write_text("{}\n", encoding="utf-8")

    first = prepare_seed_corpus(SeedCorpusOptions(source_dir=source, out_dir=out))
    (source / "seed.json").unlink()
    (source / "other.yaml").write_text("ok: true\n", encoding="utf-8")
    (out / "notes.txt").write_text("operator note\n", encoding="utf-8")
    second = prepare_seed_corpus(SeedCorpusOptions(source_dir=source, out_dir=out))

    assert [seed["source"] for seed in first["seeds"]] == ["seed.json"]
    assert [seed["source"] for seed in second["seeds"]] == ["other.yaml"]
    assert not (out / "json" / "seed-0001.json").exists()
    assert (out / "yaml" / "seed-0001.yaml").is_file()
    assert (out / "notes.txt").read_text(encoding="utf-8") == "operator note\n"


def test_prepare_builtin_seed_corpus_materialises_flat_manifest(tmp_path):
    out = tmp_path / "builtin"

    manifest = prepare_builtin_seed_corpus(out)

    assert manifest["source"] == "raptor_builtin_seed_corpus"
    assert manifest["profile"] == "default"
    assert manifest["seed_count"] >= 10
    assert (out / "manifest.json").is_file()
    destinations = [seed["destination"] for seed in manifest["seeds"]]
    assert "seed-0003-json-object" in destinations
    assert "seed-0006-http-get" in destinations
    assert "seed-0014-command-prefixes" in destinations
    assert all("/" not in destination for destination in destinations)
    assert (out / "seed-0003-json-object").read_text(encoding="utf-8").startswith("{")
    assert manifest["seeds"][0]["sha256"]


def test_manifest_paths_inside_repo_are_relative(tmp_path):
    """A committed manifest (seeds/) must not embed the local checkout
    path; only out-of-repo run dirs keep their absolute form."""
    from packages.fuzzing.seed_corpus import _REPO_ROOT, _portable_path

    assert _portable_path(_REPO_ROOT / "seeds") == "seeds"
    assert _portable_path(
        _REPO_ROOT / "packages" / "fuzzing" / "data" / "seed_corpus" / "manifest.json"
    ) == "packages/fuzzing/data/seed_corpus/manifest.json"
    outside = tmp_path / "run-out"
    assert _portable_path(outside) == str(outside)


def test_generated_manifests_route_paths_through_portable_form(tmp_path):
    """The writers must actually USE the portable form — a helper that
    works but isn't called would reintroduce the checkout-path leak."""
    from packages.fuzzing.seed_corpus import _REPO_ROOT

    manifest = prepare_builtin_seed_corpus(tmp_path / "builtin")
    assert manifest["source_manifest"] == (
        "packages/fuzzing/data/seed_corpus/manifest.json"
    )
    # Only out_dir may be absolute (it genuinely lives outside the
    # checkout); no other value may embed the checkout location.
    root = str(_REPO_ROOT)
    leaks = [
        (k, v) for k, v in manifest.items()
        if k != "out_dir" and isinstance(v, str) and root in v
    ]
    assert leaks == []

    source = tmp_path / "src"
    source.mkdir()
    (source / "a.json").write_text("{}")
    copied = prepare_seed_corpus(
        SeedCorpusOptions(source_dir=source, out_dir=tmp_path / "gen"))
    import json as _json
    assert root not in copied["source_dir"]
    assert root not in _json.dumps(
        {k: v for k, v in copied.items() if k != "out_dir"})


def test_rerun_resets_own_generated_output(tmp_path):
    # Same out_dir re-run: kind dirs proven ours by the previous
    # manifest are cleared so stale seeds do not survive.
    source = tmp_path / "project"
    source.mkdir()
    (source / "config.json").write_text("{}\n", encoding="utf-8")
    out = tmp_path / "seeds"

    first = prepare_seed_corpus(SeedCorpusOptions(source_dir=source, out_dir=out))
    assert first["seed_count"] == 1
    stale = out / "json" / "stale-leftover.json"
    stale.write_text("stale\n", encoding="utf-8")

    second = prepare_seed_corpus(SeedCorpusOptions(source_dir=source, out_dir=out))
    assert second["seed_count"] == 1
    assert not stale.exists()


def test_reset_refuses_foreign_kind_directory(tmp_path):
    # 'json', 'text', 'binary'... are ordinary directory names — an
    # operator's data dir containing one must never be rmtree'd.
    source = tmp_path / "project"
    source.mkdir()
    (source / "config.json").write_text("{}\n", encoding="utf-8")
    out = tmp_path / "operator-data"
    (out / "json").mkdir(parents=True)
    precious = out / "json" / "records.json"
    precious.write_text("do not delete\n", encoding="utf-8")

    with pytest.raises(ValueError, match="refusing to reset"):
        prepare_seed_corpus(SeedCorpusOptions(source_dir=source, out_dir=out))
    assert precious.read_text(encoding="utf-8") == "do not delete\n"


def test_reset_refuses_foreign_manifest(tmp_path):
    # A manifest.json we did not write would be silently overwritten.
    source = tmp_path / "project"
    source.mkdir()
    (source / "config.json").write_text("{}\n", encoding="utf-8")
    out = tmp_path / "other-tool-out"
    out.mkdir()
    foreign = out / "manifest.json"
    foreign.write_text('{"source": "someone-else"}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="refusing to reset"):
        prepare_seed_corpus(SeedCorpusOptions(source_dir=source, out_dir=out))
    assert "someone-else" in foreign.read_text(encoding="utf-8")


def test_prepare_builtin_seed_corpus_resets_only_raptor_generated_files(tmp_path):
    out = tmp_path / "builtin"
    out.mkdir()
    operator_note = out / "operator-note.txt"
    operator_note.write_text("keep me\n", encoding="utf-8")

    first = prepare_builtin_seed_corpus(out)
    generated = out / first["seeds"][0]["destination"]
    generated.write_text("stale\n", encoding="utf-8")
    second = prepare_builtin_seed_corpus(out)

    assert operator_note.read_text(encoding="utf-8") == "keep me\n"
    assert generated.read_text(encoding="utf-8") != "stale\n"
    assert first["seed_count"] == second["seed_count"]


def test_prepare_builtin_seed_corpus_refuses_dangerous_outputs(tmp_path, monkeypatch):
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: fake_home)

    with pytest.raises(ValueError, match="too broad or dangerous"):
        prepare_builtin_seed_corpus(fake_home)

    with pytest.raises(ValueError, match="too broad or dangerous"):
        prepare_builtin_seed_corpus(Path(fake_home.anchor))


class TestBuiltinResetProvenance:
    """Deletion in the builtin-reset path must be provenance-gated —
    the generated sibling documents that contract for both helpers.
    Name-colliding operator data on FIRST contact (no generator-owned
    manifest) must be refused, never deleted; a directory is never
    rmtree'd regardless of manifest state."""

    def test_first_run_refuses_to_delete_colliding_operator_file(
        self, tmp_path,
    ):
        out = tmp_path / "builtin"
        out.mkdir()
        collide = out / "seed-0001-text-small"
        collide.write_text("OPERATOR-CONTENT\n", encoding="utf-8")
        with pytest.raises(ValueError, match="refusing"):
            prepare_builtin_seed_corpus(out)
        assert collide.read_text(encoding="utf-8") == "OPERATOR-CONTENT\n"

    def test_colliding_directory_never_rmtreed(self, tmp_path):
        out = tmp_path / "builtin"
        out.mkdir()
        nested = out / "seed-0001-text-small"
        nested.mkdir()
        (nested / "precious.txt").write_text("keep\n", encoding="utf-8")
        with pytest.raises(ValueError, match="refusing"):
            prepare_builtin_seed_corpus(out)
        assert (nested / "precious.txt").read_text(
            encoding="utf-8") == "keep\n"

    def test_colliding_directory_refused_even_with_our_manifest(
        self, tmp_path,
    ):
        out = tmp_path / "builtin"
        prepare_builtin_seed_corpus(out)
        victim = out / "seed-0001-text-small"
        victim.unlink()
        victim.mkdir()
        (victim / "precious.txt").write_text("keep\n", encoding="utf-8")
        with pytest.raises(ValueError, match="refusing"):
            prepare_builtin_seed_corpus(out)
        assert (victim / "precious.txt").read_text(
            encoding="utf-8") == "keep\n"

    def test_foreign_manifest_refused(self, tmp_path):
        import json

        out = tmp_path / "builtin"
        out.mkdir()
        (out / "manifest.json").write_text(
            json.dumps({"source": "someone-elses-tool"}),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="refusing"):
            prepare_builtin_seed_corpus(out)
        assert (out / "manifest.json").is_file(), (
            "a foreign manifest must not be unlinked"
        )

    def test_list_shaped_manifest_degrades_without_attributeerror(
        self, tmp_path,
    ):
        out = tmp_path / "builtin"
        out.mkdir()
        (out / "manifest.json").write_text('["junk"]', encoding="utf-8")
        # No collisions on disk: a corrupt manifest is treated as
        # foreign, and with nothing to delete the run may proceed —
        # but never raise AttributeError.
        with pytest.raises(ValueError, match="refusing"):
            prepare_builtin_seed_corpus(out)


def test_generated_seed_copy_is_bounded_against_growth(tmp_path, monkeypatch):
    """The stat pre-check leaves a grow window before the copy — the
    copy itself must be a bounded read so a file growing under the
    scan can never land oversize in the corpus."""
    import os

    source = tmp_path / "repo"
    source.mkdir()
    grower = source / "data.json"
    grower.write_text("{}" + "x" * 4094, encoding="utf-8")  # 4096 bytes
    out = tmp_path / "out"

    real_stat = type(grower).stat

    def lying_stat(self, **kw):
        st = real_stat(self, **kw)
        if self.name == "data.json" and st.st_size == 4096:
            vals = list(st)
            vals[6] = 100  # the pre-growth size the stat check saw
            return os.stat_result(vals)
        return st

    monkeypatch.setattr(type(grower), "stat", lying_stat)
    manifest = prepare_seed_corpus(SeedCorpusOptions(
        source_dir=source, out_dir=out, max_file_size=1024,
    ))
    copied = [s for s in manifest["seeds"] if s["source"] == "data.json"]
    assert copied == [], "grown file must not be copied past the cap"
    assert any(
        sk["path"] == "data.json" and sk["reason"] == "too large"
        for sk in manifest["skipped"]
    )


def test_prepare_builtin_refuses_symlinked_out_dir(tmp_path):
    # The out dir sits at a predictable name inside a reused run dir
    # the previous campaign's sandboxed target could write; resolve()
    # would follow the plant and every seed + the manifest os.replace
    # would land in the attacker's directory.
    attacker = tmp_path / "attacker"
    attacker.mkdir()
    out = tmp_path / "seeds"
    out.symlink_to(attacker)
    with pytest.raises(ValueError,
                       match="refusing built-in seed corpus output"):
        prepare_builtin_seed_corpus(out)
    assert list(attacker.iterdir()) == []
    # The plant is left in place for forensics, never followed.
    assert out.is_symlink()


def test_prepare_builtin_refuses_file_planted_at_out_dir(tmp_path):
    out = tmp_path / "seeds"
    out.write_text("plant")
    with pytest.raises(ValueError,
                       match="refusing built-in seed corpus output"):
        prepare_builtin_seed_corpus(out)
    assert out.read_text() == "plant"


def test_prepare_seed_corpus_stops_at_aggregate_file_budget(tmp_path):
    """The per-file cap alone scales with the tree's file count — the
    aggregate file budget must stop staging (and stop walking: skip
    records are themselves unbounded output) once reached."""
    source = tmp_path / "project"
    out = tmp_path / "seeds"
    (source / "tests").mkdir(parents=True)
    for n in range(5):
        (source / "tests" / f"case{n}.json").write_text(
            "{}\n", encoding="utf-8"
        )

    manifest = prepare_seed_corpus(
        SeedCorpusOptions(source_dir=source, out_dir=out, max_total_files=3)
    )

    assert manifest["seed_count"] == 3
    assert manifest["aggregate_budget_exhausted"] == "files"
    assert manifest["max_total_files"] == 3
    staged = sorted((out / "json").iterdir())
    assert len(staged) == 3


def test_prepare_seed_corpus_stops_at_aggregate_byte_budget(tmp_path):
    source = tmp_path / "project"
    out = tmp_path / "seeds"
    (source / "tests").mkdir(parents=True)
    for n in range(3):
        (source / "tests" / f"case{n}.json").write_bytes(b"x" * 10)

    manifest = prepare_seed_corpus(
        SeedCorpusOptions(source_dir=source, out_dir=out, max_total_bytes=25)
    )

    # 10 + 10 fits; a third 10-byte seed would exceed 25.
    assert manifest["seed_count"] == 2
    assert manifest["total_bytes"] == 20
    assert manifest["aggregate_budget_exhausted"] == "bytes"
    staged = sorted((out / "json").iterdir())
    assert len(staged) == 2


def test_prepare_seed_corpus_within_budgets_reports_no_truncation(tmp_path):
    source = tmp_path / "project"
    out = tmp_path / "seeds"
    (source / "tests").mkdir(parents=True)
    (source / "tests" / "case.json").write_bytes(b"x" * 10)

    manifest = prepare_seed_corpus(
        SeedCorpusOptions(source_dir=source, out_dir=out)
    )

    assert manifest["seed_count"] == 1
    assert manifest["total_bytes"] == 10
    assert manifest["aggregate_budget_exhausted"] is None


@pytest.mark.parametrize(
    "kwargs, match",
    [
        ({"max_total_files": 0}, "max_total_files"),
        ({"max_total_files": -1}, "max_total_files"),
        ({"max_total_bytes": 0}, "max_total_bytes"),
        ({"max_total_bytes": -5}, "max_total_bytes"),
    ],
)
def test_prepare_seed_corpus_rejects_non_positive_budgets(
    tmp_path, kwargs, match,
):
    source = tmp_path / "project"
    source.mkdir()
    out = tmp_path / "seeds"

    with pytest.raises(ValueError, match=match):
        prepare_seed_corpus(
            SeedCorpusOptions(source_dir=source, out_dir=out, **kwargs)
        )
