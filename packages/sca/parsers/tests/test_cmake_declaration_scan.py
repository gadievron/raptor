"""Argument boundaries for CMake FetchContent declarations."""

from packages.sca.parsers.cmake_fetchcontent import _iter_declarations


def test_separators_and_argument_whitespace() -> None:
    text = (
        "fetchcontent_DECLARE \n(\t_Lib-2 \r\n  URL archive.zip  )\n"
        "FetchContent_Declare(empty  )\n"
        "FetchContent_Declare(missing_separator)\n"
        "FetchContent_Declare(next URL next.zip)"
    )
    assert list(_iter_declarations(text)) == [
        ("_Lib-2", "URL archive.zip  "),
        ("empty", ""),
        ("next", "URL next.zip"),
    ]


def test_argument_limit_excludes_name_and_separator() -> None:
    args = "URL ".ljust(4000, "a")
    text = (
        f"FetchContent_Declare(exact \n  {args})\n"
        f"FetchContent_Declare(over {args}b)\n"
        "FetchContent_Declare(next URL next.zip)"
    )
    assert list(_iter_declarations(text)) == [
        ("exact", args),
        ("next", "URL next.zip"),
    ]
