"""Tests for axis-2 grade classifier (same_function / same_path / dominates).

The classifier reads source structure (brace depth + preceding
return/goto) to upgrade abort grade from the default same_function
to same_path or dominates when warranted. Drives verdict policy's
per-grade proximity gate.
"""

from __future__ import annotations



from packages.source_intel.analyze import (
    GRADE_DOMINATES,
    GRADE_SAME_FUNCTION,
    GRADE_SAME_PATH,
    _classify_abort_grade,
)


def test_classifier_handles_missing_file():
    assert _classify_abort_grade("/no/such/file.c", 5) == GRADE_SAME_FUNCTION


def test_classifier_handles_out_of_range(tmp_path):
    f = tmp_path / "x.c"
    f.write_text("int main(void) { return 0; }\n")
    assert _classify_abort_grade(str(f), 100) == GRADE_SAME_FUNCTION


def test_classifier_dominates_unconditional_at_function_start(tmp_path):
    """Unconditional abort at depth 1 (function body) with no
    preceding return/goto → DOMINATES."""
    f = tmp_path / "dom.c"
    f.write_text(
        "void op(void)\n"        # line 1
        "{\n"                    # line 2
        "    BUG();\n"           # line 3 — depth 1, no prior return
        "    return;\n"          # line 4
        "}\n"                    # line 5
    )
    assert _classify_abort_grade(str(f), 3) == GRADE_DOMINATES


def test_classifier_same_path_inside_if_body(tmp_path):
    """Abort inside an if-body (depth 2) → SAME_PATH."""
    f = tmp_path / "sp.c"
    f.write_text(
        "void op(int *p)\n"      # 1
        "{\n"                    # 2
        "    if (!p) {\n"        # 3
        "        BUG();\n"       # 4 — depth 2
        "    }\n"                # 5
        "    *p = 1;\n"          # 6
        "}\n"                    # 7
    )
    assert _classify_abort_grade(str(f), 4) == GRADE_SAME_PATH


def test_classifier_downgrades_when_brace_less_if_return(tmp_path):
    """Conservative behavior on brace-less `if (cond) return;`:
    the `return -1;` sits at depth 1 in the brace tracker (no
    `{...}` around it), so the classifier sees an early-return
    preceding the abort at depth 1 and downgrades to
    SAME_FUNCTION. Documents the conservative-classifier limit —
    pure structural; doesn't reason about conditional exits."""
    f = tmp_path / "early.c"
    f.write_text(
        "int op(int x)\n"        # 1
        "{\n"                    # 2
        "    if (x < 0)\n"       # 3
        "        return -1;\n"   # 4 — at depth 1 in brace tracker
        "    BUG();\n"           # 5 — depth 1
        "    return 0;\n"        # 6
        "}\n"                    # 7
    )
    grade = _classify_abort_grade(str(f), 5)
    assert grade == GRADE_SAME_FUNCTION


def test_classifier_dominates_after_unconditional_return(tmp_path):
    """An unconditional `return` at depth 1 BEFORE the abort means
    abort is unreachable (or at least no longer dominates from
    function entry). Conservative classifier downgrades to
    SAME_FUNCTION."""
    f = tmp_path / "un.c"
    f.write_text(
        "int op(void)\n"         # 1
        "{\n"                    # 2
        "    int x = 0;\n"       # 3
        "    return x;\n"        # 4 — depth 1 unconditional return
        "    BUG();\n"           # 5 — unreachable
        "}\n"                    # 6
    )
    grade = _classify_abort_grade(str(f), 5)
    assert grade == GRADE_SAME_FUNCTION


def test_classifier_dominates_nested_braces(tmp_path):
    """Compound statement around abort — depth 1 if no `if`.

    `{ ... }` block at depth 1 is unusual but valid; abort inside
    counts as depth 2."""
    f = tmp_path / "nested.c"
    f.write_text(
        "void op(void)\n"        # 1
        "{\n"                    # 2
        "    {\n"                # 3 — bare block, depth 2
        "        BUG();\n"       # 4 — depth 3
        "    }\n"                # 5
        "}\n"                    # 6
    )
    grade = _classify_abort_grade(str(f), 4)
    assert grade == GRADE_SAME_PATH


def test_classifier_ignores_braces_inside_block_comments(tmp_path):
    """A brace on an interior line of a multi-line block comment must
    not close the if-body: DOMINATES is the adapter's strongest
    NOT_EXPLOITABLE lever (no proximity gate), so a comment-planted
    `}` in a hostile repo would suppress every memory-corruption
    finding below a branch-local abort. The classifier reads the
    shared sanitized view, exactly like the adapter's own lexical
    helpers."""
    control = tmp_path / "control.c"
    hostile = tmp_path / "hostile.c"
    filler = "".join(f"    /* filler {i} */\n" for i in range(6))
    for path, comment in (
        (control, "        /* benign */\n"),
        (hostile, "        /*\n}\n        */\n"),
    ):
        path.write_text(
            "int victim(char *src, unsigned long n)\n"
            "{\n"
            "    if (rare_debug_cond) {\n"
            + comment +
            "        BUG_ON(bad_state);\n"
            "    }\n"
            + filler +
            "    memcpy(dst, src, n);\n"
            "    return 0;\n"
            "}\n"
        )
    control_line = next(
        i for i, ln in enumerate(
            control.read_text().splitlines(), 1) if "BUG_ON" in ln
    )
    hostile_line = next(
        i for i, ln in enumerate(
            hostile.read_text().splitlines(), 1) if "BUG_ON" in ln
    )
    assert _classify_abort_grade(str(control), control_line) == GRADE_SAME_PATH
    assert _classify_abort_grade(str(hostile), hostile_line) == GRADE_SAME_PATH, (
        "comment-planted brace forged the grade"
    )


def test_classifier_ignores_braces_in_strings(tmp_path):
    f = tmp_path / "s.c"
    f.write_text(
        'void op(int x)\n'                    # 1
        '{\n'                                 # 2
        '    if (x) {\n'                      # 3
        '        log("closing } brace");\n'   # 4
        '        BUG();\n'                    # 5 — still depth 2
        '    }\n'                             # 6
        '}\n'                                 # 7
    )
    assert _classify_abort_grade(str(f), 5) == GRADE_SAME_PATH


def test_classifier_single_line_conditional_never_dominates(tmp_path):
    """``if (err) { BUG(); }`` nets zero braces on its own line — a
    full-line walk sampled the branch-local abort at function-body
    depth and minted DOMINATES, auto-ruling the real sink below it
    NOT_EXPLOITABLE with no proximity gate. Branch-local = SAME_PATH."""
    f = tmp_path / "oneline.c"
    f.write_text(
        "int f(int err) {\n"           # 1
        "    if (err) { BUG(); }\n"    # 2 — conditional, same line
        "    buf[i] = x;\n"            # 3
        "    return 0;\n"              # 4
        "}\n"                          # 5
    )
    assert _classify_abort_grade(str(f), 2) == GRADE_SAME_PATH


def test_classifier_braceless_conditional_never_dominates(tmp_path):
    """Braceless ``if (err)\\n    panic();`` has no braces at all —
    the abort runs only on the error branch, never DOMINATES."""
    f = tmp_path / "braceless.c"
    f.write_text(
        "int f(int err) {\n"           # 1
        "    if (err)\n"               # 2
        '        panic("bad");\n'      # 3 — controlled, depth 1
        "    buf[i] = x;\n"            # 4
        "    return 0;\n"              # 5
        "}\n"                          # 6
    )
    assert _classify_abort_grade(str(f), 3) == GRADE_SAME_PATH


def test_classifier_braceless_else_never_dominates(tmp_path):
    f = tmp_path / "brelse.c"
    f.write_text(
        "int f(int err) {\n"           # 1
        "    if (err)\n"               # 2
        "        fixup();\n"           # 3
        "    else\n"                   # 4
        "        BUG();\n"             # 5 — else branch only
        "    return 0;\n"              # 6
        "}\n"                          # 7
    )
    assert _classify_abort_grade(str(f), 5) == GRADE_SAME_PATH


def test_classifier_unconditional_control_still_dominates(tmp_path):
    """Both directions: the conditional downgrade must not eat the
    genuine case — an unconditional straight-line abort whose
    preceding statement terminates normally keeps DOMINATES."""
    f = tmp_path / "straight.c"
    f.write_text(
        "int f(int err) {\n"           # 1
        "    int y = g(err);\n"        # 2
        "    BUG();\n"                 # 3 — every path reaches this
        "    buf[i] = y;\n"            # 4
        "    return 0;\n"              # 5
        "}\n"                          # 6
    )
    assert _classify_abort_grade(str(f), 3) == GRADE_DOMINATES


def test_classifier_skips_preprocessor_lines(tmp_path):
    """`#define X { ... }`-style directives are not control flow;
    their braces must not skew the depth walk."""
    f = tmp_path / "pp.c"
    f.write_text(
        "#define OPEN {\n"        # 1 — unbalanced brace in a directive
        "void op(void)\n"         # 2
        "{\n"                     # 3
        "    BUG();\n"            # 4 — depth 1 of the real function
        "}\n"                     # 5
    )
    assert _classify_abort_grade(str(f), 4) == GRADE_DOMINATES
