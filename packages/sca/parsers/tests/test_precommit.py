"""Tests for the ``.pre-commit-config.yaml`` parser."""

from __future__ import annotations

from pathlib import Path

import pytest

from packages.sca.models import PinStyle
from packages.sca.parsers.precommit import (
    _canonicalise_repo,
    _classify_rev,
    parse,
)


def _write(tmp_path: Path, content: str, name: str = ".pre-commit-config.yaml") -> Path:
    p = tmp_path / name
    p.write_text(content)
    return p


# ---------------------------------------------------------------------------
# Mapped repos → underlying registry
# ---------------------------------------------------------------------------


def test_mapped_ruff_emits_pypi(tmp_path):
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/astral-sh/ruff-pre-commit
    rev: v0.6.9
    hooks:
      - id: ruff
""")
    [d] = parse(p)
    assert d.ecosystem == "PyPI"
    assert d.name == "ruff"
    assert d.version == "v0.6.9"
    assert d.purl == "pkg:pypi/ruff@v0.6.9"
    assert d.scope == "dev"
    assert d.source_kind == "precommit"
    assert d.source_extra["hook_ids"] == ["ruff"]
    assert d.parser_confidence.level == "high"


def test_mapped_black_emits_pypi(tmp_path):
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/psf/black
    rev: 24.10.0
    hooks:
      - id: black
""")
    [d] = parse(p)
    assert d.ecosystem == "PyPI"
    assert d.name == "black"
    assert d.version == "24.10.0"


def test_mapped_eslint_emits_npm(tmp_path):
    """``mirrors-eslint`` maps to npm:eslint, not PyPI."""
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/pre-commit/mirrors-eslint
    rev: v9.10.0
    hooks:
      - id: eslint
""")
    [d] = parse(p)
    assert d.ecosystem == "npm"
    assert d.name == "eslint"
    assert d.purl == "pkg:npm/eslint@v9.10.0"


def test_mapped_dotgit_url_canonicalises(tmp_path):
    """``...black.git`` maps the same as ``...black``."""
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/psf/black.git
    rev: 24.10.0
    hooks: []
""")
    [d] = parse(p)
    assert d.ecosystem == "PyPI"
    assert d.name == "black"


def test_mapped_ssh_url_canonicalises(tmp_path):
    p = _write(tmp_path, """\
repos:
  - repo: git@github.com:psf/black.git
    rev: 24.10.0
    hooks: []
""")
    [d] = parse(p)
    assert d.ecosystem == "PyPI"
    assert d.name == "black"


def test_mapped_case_insensitive(tmp_path):
    """``Astral-SH/ruff-PRE-commit`` (mixed case) still maps."""
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/Astral-SH/ruff-PRE-commit
    rev: v0.6.9
    hooks: []
""")
    [d] = parse(p)
    assert d.name == "ruff"


# ---------------------------------------------------------------------------
# Unmapped repos → GitHub fallback
# ---------------------------------------------------------------------------


def test_unmapped_repo_falls_back_to_github(tmp_path):
    """Some custom-org pre-commit repo isn't in the curated map.
    Emit with ecosystem=GitHub for SBOM visibility."""
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/myorg/custom-hooks
    rev: v1.0.0
    hooks:
      - id: my-check
""")
    [d] = parse(p)
    assert d.ecosystem == "GitHub"
    assert d.name == "myorg/custom-hooks"
    assert d.purl == "pkg:github/myorg/custom-hooks@v1.0.0"
    # Lower confidence: unmapped means we can't verify the
    # downstream package mapping.
    assert d.parser_confidence.level == "medium"


# ---------------------------------------------------------------------------
# Skip cases
# ---------------------------------------------------------------------------


def test_local_repo_skipped(tmp_path):
    """``repo: local`` declares hooks running scripts in the
    current repo — no external version, nothing to scan."""
    p = _write(tmp_path, """\
repos:
  - repo: local
    hooks:
      - id: my-script
        entry: scripts/check.sh
""")
    assert parse(p) == []


def test_meta_repo_skipped(tmp_path):
    """pre-commit's ``meta`` pseudo-repo for built-in hooks."""
    p = _write(tmp_path, """\
repos:
  - repo: meta
    hooks:
      - id: check-hooks-apply
""")
    assert parse(p) == []


def test_missing_rev_skipped(tmp_path):
    """No ``rev:`` field — skip silently."""
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/psf/black
    hooks:
      - id: black
""")
    assert parse(p) == []


def test_malformed_yaml(tmp_path):
    p = _write(tmp_path, ":\n  - garbage")
    # Either empty deps OR no crash — both acceptable. Parser must
    # not raise.
    assert parse(p) == []


def test_top_level_array(tmp_path):
    """Top-level array, not dict — common YAML mistake. Don't crash."""
    p = _write(tmp_path, "- foo\n- bar\n")
    assert parse(p) == []


def test_repos_block_not_a_list(tmp_path):
    p = _write(tmp_path, "repos:\n  not_a_list: true\n")
    assert parse(p) == []


def test_yml_extension(tmp_path):
    """Both ``.yaml`` and ``.yml`` extensions are valid pre-commit
    config names."""
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/psf/black
    rev: 24.10.0
    hooks: []
""", name=".pre-commit-config.yml")
    [d] = parse(p)
    assert d.name == "black"


# ---------------------------------------------------------------------------
# Multi-repo + multi-hook
# ---------------------------------------------------------------------------


def test_multiple_repos_emitted_independently(tmp_path):
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/astral-sh/ruff-pre-commit
    rev: v0.6.9
    hooks:
      - id: ruff
  - repo: https://github.com/psf/black
    rev: 24.10.0
    hooks:
      - id: black
  - repo: local
    hooks:
      - id: local-thing
""")
    deps = parse(p)
    by_name = {d.name: d for d in deps}
    assert "ruff" in by_name
    assert "black" in by_name
    assert len(deps) == 2          # local skipped


def test_multiple_hooks_per_repo_emit_one_dep(tmp_path):
    """Multiple hooks under the same repo + rev pin → one
    Dependency. The hook IDs are captured in source_extra for
    SBOM context."""
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/astral-sh/ruff-pre-commit
    rev: v0.6.9
    hooks:
      - id: ruff
      - id: ruff-format
""")
    [d] = parse(p)
    assert d.source_extra["hook_ids"] == ["ruff", "ruff-format"]


# ---------------------------------------------------------------------------
# Pin classification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("repo,prefix", [
    ("github.com/psf/black", "pkg:pypi/black"),
    ("github.com/myorg/custom-hooks", "pkg:github/myorg/custom-hooks"),
    ("git.example.org/org/hooks", "pkg:generic/git.example.org/org/hooks"),
])
@pytest.mark.parametrize("rev,encoded,pin_style", [
    ("feature/check", "feature%2Fcheck", PinStyle.UNKNOWN),
    ("feature%2Fcheck", "feature%252Fcheck", PinStyle.UNKNOWN),
    ("v1#test", "v1%23test", PinStyle.EXACT),
    ("v1.2.3", "v1.2.3", PinStyle.EXACT),
    ("a" * 40, "a" * 40, PinStyle.GIT),
])
def test_repo_revision_encoded_only_in_purl(tmp_path, repo, prefix, rev, encoded, pin_style):
    p = _write(tmp_path, f"""\
repos:
  - repo: https://{repo}
    rev: "{rev}"
    hooks:
      - id: check
      - id: format
""")
    [dep] = parse(p)
    assert dep.purl == f"{prefix}@{encoded}"
    assert dep.version == rev
    assert dep.pin_style is pin_style
    assert dep.scope == "dev"
    assert dep.source_extra["hook_ids"] == ["check", "format"]


def test_sha_pin_classified_as_git(tmp_path):
    sha = "a" * 40
    p = _write(tmp_path, f"""\
repos:
  - repo: https://github.com/psf/black
    rev: {sha}
    hooks: []
""")
    [d] = parse(p)
    assert d.pin_style == PinStyle.GIT


def test_classify_rev_helper():
    assert _classify_rev("v1.2.3") == PinStyle.EXACT
    assert _classify_rev("24.10.0") == PinStyle.EXACT
    assert _classify_rev("a" * 40) == PinStyle.GIT
    assert _classify_rev("main") == PinStyle.UNKNOWN


# ---------------------------------------------------------------------------
# _canonicalise_repo helper
# ---------------------------------------------------------------------------


def test_canonicalise_https():
    assert _canonicalise_repo(
        "https://github.com/psf/black",
    ) == "github.com/psf/black"


def test_canonicalise_strips_dotgit():
    assert _canonicalise_repo(
        "https://github.com/psf/black.git",
    ) == "github.com/psf/black"


def test_canonicalise_lowercases():
    assert _canonicalise_repo(
        "https://GitHub.com/PSF/Black",
    ) == "github.com/psf/black"


def test_canonicalise_ssh_form():
    assert _canonicalise_repo(
        "git@github.com:psf/black.git",
    ) == "github.com/psf/black"


def test_canonicalise_returns_none_for_garbage():
    assert _canonicalise_repo("") is None
    assert _canonicalise_repo("not a url") is None


# ---------------------------------------------------------------------------
# additional_dependencies extraction
# ---------------------------------------------------------------------------


def test_additional_dependencies_extracted_for_pypi_hook(tmp_path):
    """``mirrors-mypy`` typically has ``additional_dependencies:
    ["pydantic>=2.5", "types-PyYAML"]``. Each becomes a PyPI
    Dependency in the ``precommit_additional`` source kind."""
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/pre-commit/mirrors-mypy
    rev: v1.11.2
    hooks:
      - id: mypy
        additional_dependencies: ["pydantic>=2.5", "types-PyYAML"]
""")
    deps = parse(p)
    by_name = {d.name: d for d in deps}
    # The mypy main row + two additional dep rows.
    assert "mypy" in by_name
    assert "pydantic" in by_name
    # PEP 503-normalised, like every other PyPI parser — OSV keys
    # PyPI advisories on the normalised spelling.
    assert "types-pyyaml" in by_name
    assert "types-PyYAML" not in by_name
    assert by_name["pydantic"].ecosystem == "PyPI"
    assert by_name["pydantic"].version == ">=2.5"
    assert by_name["pydantic"].pin_style == PinStyle.RANGE
    assert by_name["pydantic"].source_kind == "precommit_additional"
    assert by_name["pydantic"].source_extra["hook_id"] == "mypy"


@pytest.mark.parametrize("spec", [
    "Example_Pkg~=1.4.2",
    "Example_Pkg ~= 1.4.2",
    "Example_Pkg[cli]~=1.4.2",
])
def test_additional_dependencies_python_compatible_release(tmp_path, spec):
    p = _write(tmp_path, _local_python_hook(spec))
    [dep] = parse(p)
    assert dep.ecosystem == "PyPI"
    assert dep.name == "example-pkg"
    assert dep.version == "1.4.2"
    assert dep.pin_style is PinStyle.TILDE
    assert dep.purl == "pkg:pypi/example-pkg@1.4.2"
    assert dep.source_kind == "precommit_additional"
    assert dep.source_extra == {
        "spec": spec, "hook_id": "check", "hook_repo": "local",
    }


def test_additional_dependencies_compound_compatible_release(tmp_path):
    spec = "example~=1.4.2,!=1.4.3"
    [dep] = parse(_write(tmp_path, _local_python_hook(spec)))
    assert dep.pin_style is PinStyle.RANGE
    assert dep.version is None
    assert dep.purl == "pkg:pypi/example"
    assert dep.source_extra["spec"] == spec


def _local_python_hook(spec: str) -> str:
    return f"""\
repos:
  - repo: local
    hooks:
      - id: check
        name: Check
        language: python
        entry: python check.py
        additional_dependencies: ["{spec}"]
"""


def test_additional_dependencies_inherits_npm_for_npm_hook(tmp_path):
    """``mirrors-eslint`` is npm — its additional_dependencies
    should also be classified as npm."""
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/pre-commit/mirrors-eslint
    rev: v9.10.0
    hooks:
      - id: eslint
        additional_dependencies: ["eslint-plugin-foo@2.0.0"]
""")
    deps = parse(p)
    by_name = {d.name: d for d in deps}
    assert "eslint-plugin-foo" in by_name
    assert by_name["eslint-plugin-foo"].ecosystem == "npm"
    assert by_name["eslint-plugin-foo"].version == "2.0.0"


def test_additional_dependencies_unmapped_repo_defaults_to_pypi(tmp_path):
    """Unmapped repo + additional_dependencies → default to PyPI
    (the dominant pre-commit shape)."""
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/myorg/custom-hook
    rev: v1.0.0
    hooks:
      - id: x
        additional_dependencies: ["helper==2.0"]
""")
    deps = parse(p)
    addl = [d for d in deps if d.source_kind == "precommit_additional"]
    assert len(addl) == 1
    assert addl[0].name == "helper"
    assert addl[0].version == "2.0"
    assert addl[0].ecosystem == "PyPI"
    assert addl[0].pin_style == PinStyle.EXACT


def test_additional_dependencies_local_hook_extracted(tmp_path):
    """``repo: local`` hooks use additional_dependencies as their
    only carrier for third-party packages — these must be surfaced
    for CVE/OSV matching."""
    p = _write(tmp_path, """\
repos:
  - repo: local
    hooks:
      - id: my-script
        entry: scripts/check.py
        additional_dependencies: ["foo==1.0"]
""")
    deps = parse(p)
    addl = [d for d in deps if d.source_kind == "precommit_additional"]
    assert len(addl) == 1
    assert addl[0].name == "foo"
    assert addl[0].version == "1.0"
    assert addl[0].ecosystem == "PyPI"


def test_additional_dependencies_pypi_equality_forms(tmp_path):
    p = _write(tmp_path, """\
repos:
  - repo: local
    hooks:
      - id: check
        additional_dependencies:
          - "Demo_Pkg[extra] == 1.2.*"
          - "legacy===Literal-Build"
          - "fixed==1.2.3"
          - "compound==1.2.3,!=1.2.4"
""")
    prefix, literal, fixed, compound = parse(p)
    assert (prefix.pin_style, prefix.version, prefix.purl) == (
        PinStyle.RANGE, None, "pkg:pypi/demo-pkg",
    )
    assert prefix.source_extra == {
        "spec": "Demo_Pkg[extra] == 1.2.*",
        "hook_id": "check",
        "hook_repo": "local",
    }
    assert (literal.pin_style, literal.version, literal.purl) == (
        PinStyle.EXACT, "Literal-Build", "pkg:pypi/legacy@Literal-Build",
    )
    assert (fixed.pin_style, fixed.version, fixed.purl) == (
        PinStyle.EXACT, "1.2.3", "pkg:pypi/fixed@1.2.3",
    )
    assert (compound.pin_style, compound.version, compound.purl) == (
        PinStyle.RANGE, None, "pkg:pypi/compound",
    )


def test_pep508_extras_stripped(tmp_path):
    """``pydantic[email]>=2.5`` — extras don't survive into the
    package name (purl uses bare name)."""
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/pre-commit/mirrors-mypy
    rev: v1.11.2
    hooks:
      - id: mypy
        additional_dependencies: ["pydantic[email]>=2.5"]
""")
    deps = parse(p)
    addl = [d for d in deps if d.source_kind == "precommit_additional"]
    assert len(addl) == 1
    assert addl[0].name == "pydantic"
    assert addl[0].version == ">=2.5"


def test_pep508_markers_preserved_only_in_provenance(tmp_path):
    pinned = 'helper[cli]==2.0 ; python_version < "2"'
    unpinned = 'other;sys_platform == "win32"'
    p = _write(tmp_path, f"""\
repos:
  - repo: local
    hooks:
      - id: check
        additional_dependencies:
          - '{pinned}'
          - '{unpinned}'
""")
    exact, wildcard = parse(p)
    assert exact.version == "2.0"
    assert exact.pin_style is PinStyle.EXACT
    assert exact.purl == "pkg:pypi/helper@2.0"
    assert exact.source_extra["spec"] == pinned
    assert wildcard.version is None
    assert wildcard.pin_style is PinStyle.WILDCARD
    assert wildcard.purl == "pkg:pypi/other"
    assert wildcard.source_extra["spec"] == unpinned


def test_additional_dependencies_keep_url_semicolons(tmp_path):
    url = "https://example.org/files;v=1/helper.zip"
    p = _write(tmp_path, f"""\
repos:
  - repo: local
    hooks:
      - id: check
        additional_dependencies: ["helper @ {url}"]
""")
    dep, = parse(p)
    assert dep.version == url

    p = _write(tmp_path, _addl_config(f"helper@{url}"))
    npm = next(d for d in parse(p) if d.name == "helper")
    assert npm.ecosystem == "npm"
    assert npm.version == url


def test_additional_dependencies_string_form_skipped(tmp_path):
    """``additional_dependencies: "foo"`` (string, not list) — non-
    standard, skip silently."""
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/pre-commit/mirrors-mypy
    rev: v1.11.2
    hooks:
      - id: mypy
        additional_dependencies: "foo"
""")
    deps = parse(p)
    addl = [d for d in deps if d.source_kind == "precommit_additional"]
    assert addl == []


def test_multiple_hooks_each_with_their_own_additional_deps(tmp_path):
    """Two hooks in the same repo, each with their own
    ``additional_dependencies`` list."""
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/pre-commit/mirrors-mypy
    rev: v1.11.2
    hooks:
      - id: mypy
        additional_dependencies: ["pydantic>=2.5"]
      - id: mypy-strict
        additional_dependencies: ["types-PyYAML"]
""")
    deps = parse(p)
    addl = {d.name: d for d in deps if d.source_kind == "precommit_additional"}
    assert addl["pydantic"].source_extra["hook_id"] == "mypy"
    assert addl["types-pyyaml"].source_extra["hook_id"] == "mypy-strict"


# ---------------------------------------------------------------------------
# additional_dependencies '@'-separated version specs
# ---------------------------------------------------------------------------

def _addl_config(spec: str) -> str:
    return (
        "repos:\n"
        "  - repo: https://github.com/pre-commit/mirrors-eslint\n"
        "    rev: v8.0.0\n"
        "    hooks:\n"
        "      - id: eslint\n"
        "        additional_dependencies:\n"
        f'          - "{spec}"\n'
    )


@pytest.mark.parametrize(
    "config, spec, version, purl",
    [
        (_local_python_hook, "Demo_Pkg>=2.5,<3", ">=2.5,<3",
         "pkg:pypi/demo-pkg@%3E%3D2.5%2C%3C3"),
        (_addl_config, "Demo-Pkg@>=1.2.0 <2 || >=3", ">=1.2.0 <2 || >=3",
         "pkg:npm/demo-pkg@%3E%3D1.2.0%20%3C2%20%7C%7C%20%3E%3D3"),
    ],
)
def test_addl_range_encoded_only_in_purl(tmp_path, config, spec, version, purl):
    deps = parse(_write(tmp_path, config(spec)))
    [dep] = [d for d in deps if d.source_kind == "precommit_additional"]
    assert dep.name == "demo-pkg"
    assert dep.pin_style is PinStyle.RANGE
    assert dep.version == version
    assert dep.source_extra["spec"] == spec
    assert dep.purl == purl


def test_addl_at_caret_range_classified_caret(tmp_path: Path) -> None:
    # ``pkg@^1.0`` used to fall through every range check (the ``@``
    # separator was left attached) and came out EXACT with the caret
    # embedded in the version string.
    p = tmp_path / ".pre-commit-config.yaml"
    p.write_text(_addl_config("eslint-plugin-x@^8.0.0"), encoding="utf-8")
    d = next(d for d in parse(p) if d.name == "eslint-plugin-x")
    assert d.pin_style is PinStyle.CARET
    assert d.version == "8.0.0"


def test_addl_at_tilde_range_classified_tilde(tmp_path: Path) -> None:
    p = tmp_path / ".pre-commit-config.yaml"
    p.write_text(_addl_config("prettier@~2.0"), encoding="utf-8")
    d = next(d for d in parse(p) if d.name == "prettier")
    assert d.pin_style is PinStyle.TILDE
    assert d.version == "2.0"


def test_addl_at_bare_version_stays_exact(tmp_path: Path) -> None:
    # Other direction: ``pkg@1.2.3`` is a plain pin and stays EXACT.
    p = tmp_path / ".pre-commit-config.yaml"
    p.write_text(_addl_config("eslint-config-x@8.57.0"), encoding="utf-8")
    d = next(d for d in parse(p) if d.name == "eslint-config-x")
    assert d.pin_style is PinStyle.EXACT
    assert d.version == "8.57.0"


def test_additional_dependencies_pypi_names_pep503_normalised(tmp_path):
    """Non-canonical PyPI spellings in additional_dependencies must be
    PEP 503-folded — the as-written form breaks OSV matching and
    join-key parity with every other PyPI parser."""
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/pre-commit/mirrors-mypy
    rev: v1.11.2
    hooks:
      - id: mypy
        additional_dependencies: ["Flask_SQLAlchemy==3.1.1"]
""")
    deps = parse(p)
    by_name = {d.name: d for d in deps}
    assert "flask-sqlalchemy" in by_name
    assert by_name["flask-sqlalchemy"].version == "3.1.1"


def test_additional_dependencies_npm_names_case_folded(tmp_path):
    """The npm arm routes through the same canonical fold as PyPI
    (``naming.fold_name`` lowercases npm, matching the inline-install
    producer) — a hand-rolled PyPI-only special case left as-written
    npm casing breaking join-key parity, scoped names included."""
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/pre-commit/mirrors-eslint
    rev: v9.10.0
    hooks:
      - id: eslint
        additional_dependencies:
          - "ESLint-Plugin-Foo@2.0.0"
          - "@Scope/Name@1.0.0"
""")
    deps = parse(p)
    by_name = {d.name: d for d in deps}
    assert "eslint-plugin-foo" in by_name
    assert by_name["eslint-plugin-foo"].version == "2.0.0"
    assert "@scope/name" in by_name
    assert by_name["@scope/name"].version == "1.0.0"


def test_repo_map_loaded_once_per_parse(tmp_path, monkeypatch):
    """The curated repo-map is one JSON file: `parse` loads it once and
    hands it to the per-entry extractor — re-loading per repos-entry
    was an N+1 file read/parse on every config."""
    import packages.sca.parsers.precommit as pc

    calls = {"n": 0}
    real = pc._load_repo_map

    def _counting():
        calls["n"] += 1
        return real()

    monkeypatch.setattr(pc, "_load_repo_map", _counting)
    p = _write(tmp_path, """\
repos:
  - repo: https://github.com/pre-commit/mirrors-mypy
    rev: v1.11.2
    hooks:
      - id: mypy
        additional_dependencies: ["pydantic>=2.5"]
  - repo: https://github.com/pre-commit/mirrors-eslint
    rev: v9.10.0
    hooks:
      - id: eslint
        additional_dependencies: ["eslint-plugin-foo@2.0.0"]
  - repo: https://github.com/astral-sh/ruff-pre-commit
    rev: v0.6.0
    hooks:
      - id: ruff
""")
    deps = pc.parse(p)
    assert deps  # non-vacuous
    assert calls["n"] == 1


def test_pep508_direct_reference_marker_keeps_url_semicolons(tmp_path):
    url = "https://example.org/files;v=1/helper.zip"
    spec = f'helper @ {url} ; python_version < "3"'
    p = _write(tmp_path, f"""\
repos:
  - repo: local
    hooks:
      - id: check
        additional_dependencies:
          - '{spec}'
          - 'Helper[cli]@{url}\t;sys_platform == "linux"'
          - 'helper@{url};part=2'
""")
    marked, tabbed, plain = parse(p)
    for dep in (marked, tabbed):
        assert dep.name == "helper"
        assert dep.version == url
        assert dep.pin_style == PinStyle.EXACT
        assert dep.purl == f"pkg:pypi/helper@{url}"
    assert marked.source_extra == {
        "spec": spec,
        "hook_id": "check",
        "hook_repo": "local",
    }
    assert plain.version == f"{url};part=2"


def test_addl_npm_direct_reference_keeps_semicolon_suffix(tmp_path):
    ref = "https://example.org/helper.tgz ; suffix"
    p = _write(tmp_path, _addl_config(f"helper@{ref}"))
    [dep] = [d for d in parse(p) if d.source_kind == "precommit_additional"]
    assert dep.ecosystem == "npm"
    assert dep.version == ref
