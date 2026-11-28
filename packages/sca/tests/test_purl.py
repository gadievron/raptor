"""Tests for ``packages.sca.purl`` (the ``raptor-sca purl`` utility)."""

from __future__ import annotations

import pytest

from packages.sca import purl


def test_npm(capsys) -> None:
    rc = purl.main(["npm", "lodash", "4.17.21"])
    assert rc == 0
    assert capsys.readouterr().out.strip() == "pkg:npm/lodash@4.17.21"


def test_pypi_lowercases_ecosystem(capsys) -> None:
    purl.main(["PyPI", "django", "4.2.10"])
    assert capsys.readouterr().out.strip() == "pkg:pypi/django@4.2.10"


def test_maven_with_colon_in_name(capsys) -> None:
    """Maven group goes in the purl NAMESPACE segment (purl-spec),
    exactly as parsers/pom.py emits it — the verbatim ``group:artifact``
    spelling never joins parser-produced purls."""
    purl.main(["Maven", "org.apache.logging.log4j:log4j-core", "2.17.1"])
    out = capsys.readouterr().out.strip()
    assert out == "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"


def test_colon_in_name_rejected_outside_maven(capsys) -> None:
    rc = purl.main(["npm", "foo:bar", "1.0.0"])
    assert rc == 2
    assert "invalid package name" in capsys.readouterr().err


def test_malformed_maven_coordinates_rejected(capsys) -> None:
    for bad in (":log4j-core", "org.example:", "a:b:c"):
        rc = purl.main(["Maven", bad, "1.0.0"])
        assert rc == 2, f"expected rejection for {bad!r}"
        assert "invalid package name" in capsys.readouterr().err


def test_pypi_name_pep503_normalised(capsys) -> None:
    """Parsers emit PEP 503 canonical names (pkg:pypi/django, never
    pkg:pypi/Django) — the CLI must mirror them or cache keys miss."""
    purl.main(["PyPI", "Django", "4.2.10"])
    assert capsys.readouterr().out.strip() == "pkg:pypi/django@4.2.10"
    purl.main(["PyPI", "zope.interface", "6.1"])
    assert capsys.readouterr().out.strip() == "pkg:pypi/zope-interface@6.1"


def test_ecosystem_purl_types_match_parsers(capsys) -> None:
    """Purl TYPE must match what the manifest parsers emit, not the
    lowercased ecosystem display name (pkg:gem not pkg:rubygems,
    pkg:composer not pkg:packagist, pkg:conan not pkg:conancenter)."""
    for eco, name, version, expected in (
        ("RubyGems", "rails", "7.1.2", "pkg:gem/rails@7.1.2"),
        ("Packagist", "monolog", "3.5.0", "pkg:composer/monolog@3.5.0"),
        ("ConanCenter", "zlib", "1.3", "pkg:conan/zlib@1.3"),
    ):
        rc = purl.main([eco, name, version])
        assert rc == 0
        assert capsys.readouterr().out.strip() == expected


def test_github_actions_type_has_no_space(capsys) -> None:
    """"GitHub Actions" lowercases to a string with a space — not a
    legal purl type; the explicit map emits ``githubactions``."""
    rc = purl.main(["GitHub Actions", "checkout", "4"])
    assert rc == 0
    assert capsys.readouterr().out.strip() == "pkg:githubactions/checkout@4"


def test_scoped_npm_package(capsys) -> None:
    # purl-spec: the scope's ``@`` is percent-encoded in a canonical
    # purl (see test_scoped_npm_purl_percent_encodes_the_scope_at).
    purl.main(["npm", "@types/node", "20.10.5"])
    assert capsys.readouterr().out.strip() == "pkg:npm/%40types/node@20.10.5"


def test_missing_args_returns_2() -> None:
    with pytest.raises(SystemExit) as exc:
        purl.main(["npm"])
    assert exc.value.code == 2


def test_unknown_ecosystem_returns_2(capsys) -> None:
    rc = purl.main(["InvalidEcosystem", "foo", "1.0"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "unknown ecosystem" in err


def test_path_traversal_rejected(capsys) -> None:
    rc = purl.main(["PyPI", "../../etc/passwd", "1.0"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "invalid package name" in err


def test_whitespace_in_name_rejected(capsys) -> None:
    rc = purl.main(["PyPI", "foo bar", "1.0"])
    assert rc == 2


def test_ecosystem_canonicalisation(capsys) -> None:
    """Lowercase ecosystem name is normalised to canonical form."""
    purl.main(["pypi", "django", "4.2.10"])
    assert capsys.readouterr().out.strip() == "pkg:pypi/django@4.2.10"


def test_scoped_npm_purl_percent_encodes_the_scope_at() -> None:
    """purl-spec requires the scope's ``@`` as ``%40``
    (pkg:npm/%40types/node@...) — the raw spelling is not a canonical
    purl, which is this utility's whole claim."""
    import contextlib
    import io

    from packages.sca.purl import main

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = main(["npm", "@types/node", "20.10.5"])
    assert rc == 0
    assert buf.getvalue().strip() == "pkg:npm/%40types/node@20.10.5"
