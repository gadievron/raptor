"""Offline CMake bracket arguments in dependency declarations."""

from pathlib import Path

import pytest

from packages.sca.parsers.cmake_fetchcontent import _tokenise, parse_cmake_lists


@pytest.mark.parametrize("delimiter", ["", "=", "=="])
def test_bracket_repository_and_tag(tmp_path: Path, delimiter: str) -> None:
    path = tmp_path / "CMakeLists.txt"
    path.write_text(
        "FetchContent_Declare(alias\n"
        f"GIT_REPOSITORY [{delimiter}[\nhttps://github.com/team/lib.git]{delimiter}]\n"
        f"GIT_TAG [{delimiter}[v1.2.3]{delimiter}])\n"
    )
    [dep] = parse_cmake_lists(path)
    assert dep.name == "team/lib"
    assert dep.version == "v1.2.3"
    assert dep.purl == "pkg:github/team/lib@v1.2.3"
    assert dep.declared_in == path


def test_brackets_preserve_literal_text(tmp_path: Path) -> None:
    path = tmp_path / "CMakeLists.txt"
    path.write_text(
        "set(note [[FetchContent_Declare(hidden URL unused.zip)]])\n"
        "FetchContent_Declare(lib GIT_REPOSITORY local.git "
        "GIT_TAG [=[a) # ]] GIT_TAG literal]=])\n"
        "FetchContent_Declare(next URL local.zip)\n"
    )
    assert [(d.name, d.version) for d in parse_cmake_lists(path)] == [
        ("lib", "a) # ]] GIT_TAG literal"), ("next", None),
    ]


def test_bracket_initial_newline_and_exact_closer() -> None:
    assert _tokenise("[=[\r\nfirst\r\nsecond\r\n]=]") == ["first\nsecond\n"]
    assert _tokenise("[=[a ]] b ]==] c]=]") == ["a ]] b ]==] c"]
    assert _tokenise("[[\n\ntext]]") == ["\ntext"]


def test_unterminated_bracket_has_no_invented_tag(tmp_path: Path) -> None:
    path = tmp_path / "CMakeLists.txt"
    path.write_text("FetchContent_Declare(lib GIT_REPOSITORY local.git GIT_TAG [=[bad ]==])")
    assert parse_cmake_lists(path) == []


def test_bracket_delimiters_count_towards_argument_limit(tmp_path: Path) -> None:
    path = tmp_path / "CMakeLists.txt"
    args = "URL [[" + "x" * 3992 + "]]"
    path.write_text(
        f"FetchContent_Declare(limit {args})\n"
        f"FetchContent_Declare(over {args} )\n"
    )
    assert [dep.name for dep in parse_cmake_lists(path)] == ["limit"]


@pytest.mark.parametrize("word", [
    "prefix[[suffix", "prefix[=[suffix", "prefix[[suffix]]",
    r"prefix\ [[suffix", r"prefix\([[suffix", r"prefix\)[=[suffix",
])
def test_brackets_inside_unquoted_word_leave_next_declaration_visible(
    tmp_path: Path, word: str,
) -> None:
    path = tmp_path / "CMakeLists.txt"
    path.write_text(f"set(note {word})\nFetchContent_Declare(next URL local.zip)\n")
    assert [dep.name for dep in parse_cmake_lists(path)] == ["next"]


def test_escaped_space_before_brackets_in_url(tmp_path: Path) -> None:
    path = tmp_path / "CMakeLists.txt"
    path.write_text(r"FetchContent_Declare(lib URL prefix\ [[suffix.zip)")
    assert [dep.name for dep in parse_cmake_lists(path)] == ["lib"]
    assert _tokenise(r"URL prefix\ [[suffix.zip") == ["URL", "prefix [[suffix.zip"]
    assert _tokenise(r"URL first\\ [[second]]") == ["URL", "first\\", "second"]


@pytest.mark.parametrize(("tag", "expected"), [
    ("[[url]]", "url"), ("[=[Url]=]", "Url"), ('"url"', "url"),
    ("url", "url"), ("[[system]]", "system"),
])
def test_tag_named_like_keyword(tmp_path: Path, tag: str, expected: str) -> None:
    path = tmp_path / "CMakeLists.txt"
    path.write_text(
        "FetchContent_Declare(lib GIT_REPOSITORY https://github.com/team/lib.git "
        f"GIT_TAG {tag} GIT_SHALLOW TRUE)"
    )
    [dep] = parse_cmake_lists(path)
    assert dep.version == expected
    assert dep.pin_style.value == "git"
    assert dep.purl == f"pkg:github/team/lib@{expected}"


def test_uppercase_bracket_keyword_starts_option(tmp_path: Path) -> None:
    path = tmp_path / "CMakeLists.txt"
    path.write_text("FetchContent_Declare(lib GIT_REPOSITORY local.git GIT_TAG [[URL]] local.zip)")
    [dep] = parse_cmake_lists(path)
    assert not dep.version
    assert dep.pin_style.value == "wildcard"
