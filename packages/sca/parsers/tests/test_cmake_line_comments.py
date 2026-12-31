"""Line comments in synthetic CMake dependency declarations."""

from pathlib import Path

from packages.sca.parsers.cmake_fetchcontent import parse_cmake_lists


def _dependencies(tmp_path: Path, text: str) -> list[tuple[str, str | None]]:
    path = tmp_path / "CMakeLists.txt"
    path.write_text(text)
    return [(dep.name, dep.version) for dep in parse_cmake_lists(path)]


def test_commented_declarations_between_live_neighbours(tmp_path: Path) -> None:
    assert _dependencies(tmp_path, """
        FetchContent_Declare(one URL one.zip) # FetchContent_Declare(old URL old.zip)
        # FetchContent_Declare(disabled URL disabled.zip)
        FetchContent_Declare(two URL two.zip)
    """) == [("one", None), ("two", None)]


def test_commented_opener_does_not_consume_next_declaration(tmp_path: Path) -> None:
    assert _dependencies(tmp_path, """
        # FetchContent_Declare(old
        FetchContent_Declare(live URL live.zip)
    """) == [("live", None)]


def test_commented_parenthesis_and_quoted_hash(tmp_path: Path) -> None:
    assert _dependencies(tmp_path, """
        FetchContent_Declare(lib
            GIT_REPOSITORY local.git # old tag (removed)
            GIT_TAG "release#2" # ignored
        )
    """) == [("lib", "release#2")]


def test_comment_counts_towards_argument_limit(tmp_path: Path) -> None:
    args = "URL lib.zip #".ljust(3999) + "\n"
    assert _dependencies(tmp_path, (
        f"FetchContent_Declare(limit {args})\n"
        f"FetchContent_Declare(over {args} )\n"
    )) == [("limit", None)]


def test_leading_comment_counts_towards_argument_limit(tmp_path: Path) -> None:
    args = "#".ljust(4000) + "\nURL lib.zip"
    assert _dependencies(tmp_path, f"FetchContent_Declare(over {args})") == []


def test_inline_bracket_comment_preserves_closing_parenthesis(tmp_path: Path) -> None:
    assert _dependencies(tmp_path, """
        FetchContent_Declare(live URL live.zip #[[note]])
        FetchContent_Declare(next URL next.zip)
    """) == [("live", None), ("next", None)]


def test_bracket_comment_uses_matching_delimiter(tmp_path: Path) -> None:
    assert _dependencies(tmp_path, """
        #[=[ disabled ]]
        FetchContent_Declare(hidden URL hidden.zip)
        ]=] FetchContent_Declare(live URL live.zip)
    """) == [("live", None)]


def test_escaped_quote_and_bracket_argument_preserve_hashes(tmp_path: Path) -> None:
    assert _dependencies(tmp_path, r'''
        set(note "a\"#b" [=[#literal]=]) FetchContent_Declare(live URL live.zip)
    ''') == [("live", None)]


def test_unmatched_quote_leaves_comments_visible(tmp_path: Path) -> None:
    assert _dependencies(tmp_path, '''
        set(note "unfinished
        # FetchContent_Declare(hidden URL hidden.zip)
        FetchContent_Declare(live URL live.zip)
    ''') == [("live", None)]
