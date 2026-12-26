"""PHP-lite lexer soundness pins: PHP-mode boundaries and inline HTML.

The projection's verdicts are only as sound as the lexer's idea of
where PHP code is. These pins cover the boundary shapes that used to
desync it, each with the mutant proving the opposite shape still
projects the other way (two-direction doctrine):

1. ``?>`` inside a quoted string / block comment / heredoc stays PHP
   mode (as in PHP itself) — a real check call after it must be seen.
2. ``?>`` inside a ``//`` one-line comment LEAVES PHP mode (as in PHP
   itself) — HTML after it is real output.
3. Inline HTML is prose: an apostrophe or markup braces in it must not
   open a phantom string / desync the brace table for later code.
4. A function body interleaved with ``?>…<?php`` (idiomatic template
   helper) parses, and its inline HTML is the FUNCTION's output, not
   the file's — it must not truncate the top-level pre-output prefix.
"""

from __future__ import annotations

from pathlib import Path

from core.concepts.token_map import _build_token_map

MODEL = {
    "token_checks": [
        {"name": "om_verify_request_stamp", "kind": "csrf",
         "provenance": "mechanical"},
    ],
}


def _single(root: Path, source: str) -> dict:
    entry = root / "entry.php"
    entry.write_text(source, encoding="utf-8")
    payload = _build_token_map(
        MODEL, [{"entry": "entry", "file": "entry.php"}], root,
    )
    return payload["entries"][0]


class TestCloseTagInLiterals:
    def test_close_tag_in_double_quoted_string_stays_php(self, tmp_path):
        rec = _single(
            tmp_path,
            '<?php\n$msg = "closing tag is ?> in PHP";\n'
            "om_verify_request_stamp();\n",
        )
        assert rec["status"] == "enforced"

    def test_close_tag_in_single_quoted_string_stays_php(self, tmp_path):
        rec = _single(
            tmp_path,
            "<?php\n$msg = 'literal ?> here';\n"
            "om_verify_request_stamp();\n",
        )
        assert rec["status"] == "enforced"

    def test_close_tag_in_block_comment_stays_php(self, tmp_path):
        rec = _single(
            tmp_path,
            "<?php\n/* a ?> inside a comment */\n"
            "om_verify_request_stamp();\n",
        )
        assert rec["status"] == "enforced"

    def test_close_tag_in_heredoc_stays_php(self, tmp_path):
        rec = _single(
            tmp_path,
            "<?php\n$t = <<<EOT\nbody with ?> tag\nEOT;\n"
            "om_verify_request_stamp();\n",
        )
        assert rec["status"] == "enforced"

    def test_close_tag_in_line_comment_leaves_php(self, tmp_path):
        # PHP itself exits PHP mode at ?> even inside a // comment:
        # the markup after it is real output, so a check call in the
        # next code region is post-output and must NOT be credited.
        rec = _single(
            tmp_path,
            "<?php // note ?><p>out</p><?php\n"
            "om_verify_request_stamp();\n",
        )
        assert rec["status"] == "not_enforced"

    def test_real_close_tag_after_string_still_ends_code(self, tmp_path):
        # Mutant guard: string-awareness must not swallow a REAL ?>.
        rec = _single(
            tmp_path,
            '<?php\n$msg = "safe";\n?>\n<p>out</p>\n<?php\n'
            "om_verify_request_stamp();\n",
        )
        assert rec["status"] == "not_enforced"


class TestInlineHtmlIsProse:
    def test_html_apostrophe_does_not_open_a_string(self, tmp_path):
        # The apostrophe in the prose used to blank the following
        # function header, degrading the file to parse-failure unknown
        # (and in the worst shape promoting an uncalled body's check
        # call to top level).
        rec = _single(
            tmp_path,
            "<?php\n"
            "function helper() {\n"
            "    ?><p>Don't panic</p><?php\n"
            "}\n"
            "function dead() {\n"
            "    $m = 'x';\n"
            "    om_verify_request_stamp();\n"
            "}\n"
            "$page = 1;\n",
        )
        # dead() is never called: the check inside it earns nothing.
        assert rec["status"] == "not_enforced"

    def test_html_braces_do_not_desync_brace_matching(self, tmp_path):
        rec = _single(
            tmp_path,
            "<?php\n"
            "function render() {\n"
            "    ?><style>a { color: red; }</style><?php\n"
            "}\n"
            "om_verify_request_stamp();\n",
        )
        assert rec["status"] == "enforced"


class TestBodyHtmlIsFunctionOutput:
    def test_template_helper_body_does_not_truncate_prefix(self, tmp_path):
        rec = _single(
            tmp_path,
            "<?php\n"
            "function render() { ?><div>page</div><?php }\n"
            "om_verify_request_stamp();\n"
            "render();\n",
        )
        assert rec["status"] == "enforced"

    def test_body_short_echo_does_not_truncate_prefix(self, tmp_path):
        rec = _single(
            tmp_path,
            "<?php\n"
            "function render($x) { ?><?= $x ?><?php }\n"
            "om_verify_request_stamp();\n",
        )
        assert rec["status"] == "enforced"

    def test_top_level_html_still_truncates(self, tmp_path):
        # Mutant guard: only BODY html is excluded — the same markup
        # at top level is file output and the late check stays
        # uncredited.
        rec = _single(
            tmp_path,
            "<?php\n"
            "?><div>page</div><?php\n"
            "om_verify_request_stamp();\n",
        )
        assert rec["status"] == "not_enforced"

    def test_top_level_short_echo_still_truncates(self, tmp_path):
        rec = _single(
            tmp_path,
            "<?php $x = 1; ?><?= $x ?><?php\n"
            "om_verify_request_stamp();\n",
        )
        assert rec["status"] == "not_enforced"


class TestParenthesisedOutputConstructs:
    # echo/print are keywords, but their parenthesised spellings are
    # still output: a check call after them is post-output and earns
    # nothing.

    def test_print_with_parens_is_output(self, tmp_path):
        rec = _single(
            tmp_path,
            '<?php\nprint("hello");\n'
            "om_verify_request_stamp();\n",
        )
        assert rec["status"] == "not_enforced"

    def test_echo_with_parens_is_output(self, tmp_path):
        rec = _single(
            tmp_path,
            '<?php\necho("hello");\n'
            "om_verify_request_stamp();\n",
        )
        assert rec["status"] == "not_enforced"

    def test_check_before_print_still_enforced(self, tmp_path):
        # Mutant guard: the event must carry the print's real offset —
        # a check BEFORE the output keeps its credit.
        rec = _single(
            tmp_path,
            "<?php\nom_verify_request_stamp();\n"
            'print("hello");\n',
        )
        assert rec["status"] == "enforced"

    def test_printf_variable_name_is_not_output(self, tmp_path):
        # Mutant guard: the fix must not loosen the call scan into
        # substring matching — ``$print(`` is dynamic dispatch, and a
        # plain assignment mentioning print in a string is inert.
        rec = _single(
            tmp_path,
            "<?php\n$label = 'print';\n"
            "om_verify_request_stamp();\n",
        )
        assert rec["status"] == "enforced"
