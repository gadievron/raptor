"""Inline namespace bodies remain executable inventory review units."""
from copy import deepcopy

import pytest

from core.inventory.builder import _process_single_file
from core.inventory.script_handler import (
    _php_interstitial_is_handler, script_handler_stamp, stamp_script_handler_items,
)


@pytest.mark.parametrize("body", [
    "echo $_GET['q']", "$value = $_POST['q']", "dispatch($_GET['q'])",
    "echo 'literal { brace }'", "/* comment */ echo $_GET['q']",
])
@pytest.mark.parametrize("declaration", ["namespace App", "namespace"])
def test_inline_body_is_not_swallowed_by_namespace_prefix(body, declaration):
    prefix = f"<?php\n{declaration} {{ {body};\n"
    assert _php_interstitial_is_handler(prefix) is True
    item = {"kind": "interstitial", "name": "interstitial:1-2",
            "line_start": 1, "line_end": 2}
    assert stamp_script_handler_items([item], "php", prefix) is True
    assert script_handler_stamp(item) is True


@pytest.mark.parametrize("source", [
    "<?php\nnamespace App;\n", "<?php\nnamespace App {\n",
    "<?php\nnamespace {\n", "<?php\nnamespace App {}\n",
    "<?php\nnamespace App { // comment\n",
    "<?php\nnamespace App { /* comment */\n",
    "<?php\nnamespace App { use Vendor\\Thing;\n",
    "<?php\nnamespace App { include 'lib.php';\n",
    "<?php\nuse Vendor\\{One, Two};\n",
    "<?php\ninclude 'namespace App { literal';\n",
])
def test_wiring_only_declarations_and_literals_remain_wiring(source):
    assert _php_interstitial_is_handler(source) is False


@pytest.mark.parametrize("source", [
    "<?php\nnamespace App { include $_GET['page'];\n",
    "<?php\nnamespace App { // comment ?><?php echo $_GET['q'];\n",
    "<?php\nnamespace App { /* comment */ ?>output\n",
    "<?php\nnamespace App { echo 'use Vendor\\Thing';\n",
])
def test_dynamic_include_output_and_tag_reentry_remain_handlers(source):
    assert _php_interstitial_is_handler(source) is True


def test_original_builder_stamps_exact_prefunction_span_and_heals_reuse(tmp_path):
    source = "<?php\nnamespace App { echo $_GET['q'];\nfunction f() {}\n}\n"
    path = tmp_path / "handler.php"
    path.write_text(source, encoding="utf-8")
    record = _process_single_file(path, tmp_path, [], skip_generated=False)
    assert record is not None and record["language"] == "php"
    matches = [item for item in record["items"] if item.get("kind") == "interstitial"
               and item.get("line_start") == 1 and item.get("line_end") == 2]
    assert len(matches) == 1
    item = matches[0]
    assert script_handler_stamp(item) is True
    assert isinstance(item.get("span_hash"), str) and item["span_hash"]
    assert any(item.get("kind") == "function" and item.get("name") == "f"
               for item in record["items"])
    stale = deepcopy(record)
    for row in stale["items"]:
        if row.get("kind") == "interstitial" and row.get("line_start") == 1:
            row["script_handler"] = False
    reused = _process_single_file(path, tmp_path, [], skip_generated=False,
                                  old_files={"handler.php": stale})
    assert reused is not None
    repaired = [row for row in reused["items"] if row.get("kind") == "interstitial"
                and row.get("line_start") == 1 and row.get("line_end") == 2]
    assert len(repaired) == 1 and script_handler_stamp(repaired[0]) is True
    assert path.read_text(encoding="utf-8") == source


def test_long_namespace_body_remains_inclusion_biased_without_recursive_scan():
    source = "<?php\nnamespace " + "A" * 20000 + " { echo $_GET['q'];\n"
    assert _php_interstitial_is_handler(source) is True


@pytest.mark.parametrize("source", [
    "<?php\nnamespace\\dispatch($_GET['q']);\n",
    "<?php\nnamespace\\VALUE;\n",
    "<?php\nnamespace App { namespace\\dispatch($_GET['q']);\n",
    "<?php\nnamespace App { echo namespace\\VALUE;\n",
])
def test_namespace_relative_expressions_are_executable_not_declarations(source):
    assert _php_interstitial_is_handler(source) is True


@pytest.mark.parametrize("source", [
    "<?php\nnamespace App /* { not an opener */;\n",
    "<?php\nnamespace /* { */ App\\Nested;\n",
    "<?php\nnamespace /* { */ {\n",
    "<?php\nnamespace App /* { */ { /* literal } comment */\n",
    "<?php\nnamespace App // { is comment text\n",
])
def test_header_comments_do_not_manufacture_a_namespace_body(source):
    assert _php_interstitial_is_handler(source) is False


@pytest.mark.parametrize("header", [
    "namespace App /* { comment */ {",
    "namespace /* { */ App\\Nested {",
    "namespace /* { */ {",
])
def test_real_opener_after_header_comment_retains_inline_code(header):
    assert _php_interstitial_is_handler("<?php\n" + header + " echo $_GET['q'];\n") is True
