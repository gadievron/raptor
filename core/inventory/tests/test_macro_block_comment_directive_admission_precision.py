"""Commented directive text is not a macro declaration; no C program executes."""
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import macro_resolve as module

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, sha=None):
    actual = Path(module.__file__).resolve()
    assert actual == SRC / "core/inventory/macro_resolve.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_MACRO_ADMISSION_ROOT"), os.getenv("ANALYSIS_MACRO_ADMISSION_SHA"))


def _observe(tmp_path, source, fragment="return GHOST + REAL;"):
    (tmp_path / "owned.h").write_text(source, encoding="utf-8")
    table = module._build_macro_table(tmp_path)
    supplied = module.resolve_macros(tmp_path, fragment, table=table)
    ordinary = module.resolve_macros(tmp_path, fragment)
    return table, supplied, ordinary


def test_block_comment_directive_cannot_turn_global_into_macro(tmp_path):
    source = "int GHOST;\n/*\n#define GHOST 1\n*/\n#define REAL 2\nint f(void) { return GHOST + REAL; }\n"
    table, supplied, ordinary = _observe(tmp_path, source)
    assert table["REAL"] == ("", "2")
    assert "GHOST" not in table
    assert supplied == ordinary == [("REAL", "2")]


@pytest.mark.parametrize("directive", ["#define GHOST 1", "# define GHOST 1", "  #\tdefine GHOST 1"],
                         ids=["plain", "spaced", "indented-tab"])
def test_only_real_directive_hash_can_admit_a_definition(tmp_path, directive):
    table, supplied, ordinary = _observe(tmp_path, "int GHOST;\n/* documentation\n" + directive + "\n*/\n#define REAL 2\n")
    assert table == {"REAL": ("", "2")}
    assert supplied == ordinary == [("REAL", "2")]


@pytest.mark.parametrize("opening", ["/*", "int ordinary; /*"], ids=["line-start", "after-code"])
def test_comment_state_begins_before_the_candidate_line(tmp_path, opening):
    table, supplied, ordinary = _observe(tmp_path, "int GHOST;\n" + opening + "\n#define GHOST 1\n*/\n#define REAL 2\n")
    assert "GHOST" not in table
    assert supplied == ordinary == [("REAL", "2")]


@pytest.mark.parametrize("body", ['"/* not a comment */"', "(2 /* replacement note */ + 3)"],
                         ids=["quoted-replacement", "commented-replacement"])
def test_real_macro_preserves_exact_raw_replacement_context(tmp_path, body):
    table, supplied, ordinary = _observe(tmp_path, "#define REAL " + body + "\n", "REAL")
    assert table == {"REAL": ("", body)}
    assert supplied == ordinary == [("REAL", body)]


@pytest.mark.parametrize("comment_first", [True, False], ids=["comment-before-real", "comment-after-real"])
def test_commented_occurrence_does_not_change_real_first_definition(tmp_path, comment_first):
    note = "/*\n#define GHOST 1\n*/\n"
    real = "#define GHOST 7\n"
    table, supplied, ordinary = _observe(tmp_path, note + real if comment_first else real + note, "GHOST")
    assert table == {"GHOST": ("", "7")}
    assert supplied == ordinary == [("GHOST", "7")]


def test_line_comment_boundary_remains_nondefinition(tmp_path):
    table, supplied, ordinary = _observe(tmp_path, "int GHOST;\n// #define GHOST 1\n#define REAL 2\n")
    assert table == {"REAL": ("", "2")}
    assert supplied == ordinary == [("REAL", "2")]


def test_conditional_preprocessor_policy_is_not_expanded(tmp_path):
    table, supplied, ordinary = _observe(tmp_path, "#if 0\n#define REAL 2\n#endif\n", "REAL")
    # This source-context table deliberately does not evaluate #if conditions.
    assert table == {"REAL": ("", "2")}
    assert supplied == ordinary == [("REAL", "2")]


def test_owned_target_cache_identity_is_unchanged(tmp_path):
    table, supplied, ordinary = _observe(tmp_path, "/*\n#define GHOST 1\n*/\n#define REAL 2\n")
    cached = module._build_macro_table(tmp_path)
    assert cached is table
    assert supplied == ordinary == [("REAL", "2")]


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("pins", [(str(SRC), None), (None, "0" * 64)], ids=["root-only", "sha-only"])
def test_partial_pins_refused(pins):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(*pins)
