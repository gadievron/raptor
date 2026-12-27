"""Numeric first-result names in original Go parsed-value diagnostics.

Complete Go sources use error results only for nil checks and numeric results
for slice indexing. Outcomes remain source-only regression expectations.
"""
import pytest
from core.audit.condition_smt import check_parsed_int_contract


@pytest.mark.parametrize("source,expected", [
    pytest.param('package example\n\nimport "strconv"\n\nfunc Read(text string, xs []byte) byte {\n    n, parseErr := strconv.Atoi(text)\n    if parseErr != nil { return 0 }\n    return xs[n]\n}\n', True, id='atoi-numeric-n'),
    pytest.param('package example\n\nimport "strconv"\n\nfunc Read(text string, xs []byte) byte {\n    err, parseErr := strconv.Atoi(text)\n    if parseErr != nil { return 0 }\n    return xs[err]\n}\n', True, id='atoi-numeric-err'),
    pytest.param('package example\n\nimport "strconv"\n\nfunc Read(text string, xs []byte) byte {\n    n, err := strconv.Atoi(text)\n    if err != nil { return 0 }\n    return xs[n]\n}\n', True, id='atoi-second-error-err'),
    pytest.param('package example\n\nimport "strconv"\n\nfunc Read(text string, xs []byte) byte {\n    _, parseErr := strconv.Atoi(text)\n    if parseErr != nil { return 0 }\n    return xs[0]\n}\n', False, id='atoi-blank-first-discard'),
    pytest.param('package example\n\nimport "strconv"\n\nfunc Read(text string, xs []byte) byte {\n    n, parseErr := strconv.ParseInt(text, 10, 64)\n    if parseErr != nil { return 0 }\n    return xs[n]\n}\n', True, id='parse-int-numeric-n'),
    pytest.param('package example\n\nimport "strconv"\n\nfunc Read(text string, xs []byte) byte {\n    err, parseErr := strconv.ParseInt(text, 10, 64)\n    if parseErr != nil { return 0 }\n    return xs[err]\n}\n', True, id='parse-int-numeric-err'),
    pytest.param('package example\n\nimport "strconv"\n\nfunc Read(text string, xs []byte) byte {\n    n, err := strconv.ParseInt(text, 10, 64)\n    if err != nil { return 0 }\n    return xs[n]\n}\n', True, id='parse-int-second-error-err'),
    pytest.param('package example\n\nimport "strconv"\n\nfunc Read(text string, xs []byte) byte {\n    _, parseErr := strconv.ParseInt(text, 10, 64)\n    if parseErr != nil { return 0 }\n    return xs[0]\n}\n', False, id='parse-int-blank-first-discard'),
    pytest.param('package example\n\nimport "strconv"\n\nfunc Read(text string, xs []byte) byte {\n    n, parseErr := strconv.ParseUint(text, 10, 64)\n    if parseErr != nil { return 0 }\n    return xs[n]\n}\n', True, id='parse-uint-numeric-n'),
    pytest.param('package example\n\nimport "strconv"\n\nfunc Read(text string, xs []byte) byte {\n    err, parseErr := strconv.ParseUint(text, 10, 64)\n    if parseErr != nil { return 0 }\n    return xs[err]\n}\n', True, id='parse-uint-numeric-err'),
    pytest.param('package example\n\nimport "strconv"\n\nfunc Read(text string, xs []byte) byte {\n    n, err := strconv.ParseUint(text, 10, 64)\n    if err != nil { return 0 }\n    return xs[n]\n}\n', True, id='parse-uint-second-error-err'),
    pytest.param('package example\n\nimport "strconv"\n\nfunc Read(text string, xs []byte) byte {\n    _, parseErr := strconv.ParseUint(text, 10, 64)\n    if parseErr != nil { return 0 }\n    return xs[0]\n}\n', False, id='parse-uint-blank-first-discard'),

])
def test_original_api_numeric_result_name_and_blank_discard(source, expected):
    result = check_parsed_int_contract(source)
    assert result.narrowing_found is expected
    assert result.solver_status is None


@pytest.mark.parametrize("source", [
    pytest.param('package example\nfunc Read(text string, xs []byte, err int) byte {\n    _ = 0 // err, parseErr := strconv.Atoi(text)\n    return xs[err]\n}\n', id='inline-comment-no-origin'),
    pytest.param('package example\nfunc Read(text string, xs []byte, err int) byte {\n    _ = "err, parseErr := strconv.Atoi(text)"\n    return xs[err]\n}\n', id='interpreted-string-no-origin'),
    pytest.param('package example\nfunc Read(text string, xs []byte, err int) byte {\n    _ = `err, parseErr := strconv.Atoi(text)`\n    return xs[err]\n}\n', id='raw-backtick-string-no-origin'),

])
def test_noncode_go_result_spelling_does_not_create_origin(source):
    result = check_parsed_int_contract(source)
    assert result.narrowing_found is False
    assert result.solver_status is None


# Conservative marker refusals below mean unknown/no newly admitted err origin,
# never that the provided program is safe. No Go lexer or source fix is supplied.
@pytest.mark.parametrize("source,expected", [
    pytest.param('package example\nfunc Read(text string, xs []byte, err int) byte {\n    _ = 0 /* begin\n       err, parseErr := strconv.Atoi(text)\n       end */\n    return xs[err]\n}\n', False, id='multiline-comment-fake-origin'),
    pytest.param('package example\nfunc Read(text string, xs []byte, err int) byte {\n    _ = "quoted \\" err, parseErr := strconv.Atoi(text) \\""\n    return xs[err]\n}\n', False, id='escaped-interpreted-string-fake-origin'),
    pytest.param('package example\n\nimport "strconv"\n\nfunc Read(text string, xs []byte) byte {\n    _ = 0 // err, parseErr := strconv.Atoi(text)\n    err, parseErr := strconv.Atoi(text)\n    if parseErr != nil { return 0 }\n    return xs[err]\n}\n', True, id='real-err-after-earlier-fake-comment'),
    pytest.param('package example\n\nimport "strconv"\n\ntype R int\ntype Tagged struct { field R "err, parseErr := strconv.Atoi(text)" }\nfunc Read(text string, xs []byte) byte {\n    err, parseErr := strconv.Atoi(text)\n    if parseErr != nil { return 0 }\n    return xs[err]\n}\n', True, id='spaced-named-type-tag-admitted'),
    pytest.param('package example\n\nimport "strconv"\n\ntype R int\ntype Tagged struct { field R"err, parseErr := strconv.Atoi(text)" }\nfunc Read(text string, xs []byte) byte {\n    err, parseErr := strconv.Atoi(text)\n    if parseErr != nil { return 0 }\n    return xs[err]\n}\n', False, id='adjacent-R-tag-conservative-refusal'),
    pytest.param('package example\n\nimport "strconv"\n\ntype CountR int\ntype Tagged struct { field CountR"err, parseErr := strconv.Atoi(text)" }\nfunc Read(text string, xs []byte) byte {\n    err, parseErr := strconv.Atoi(text)\n    if parseErr != nil { return 0 }\n    return xs[err]\n}\n', False, id='adjacent-ending-R-type-tag-conservative-refusal'),
    pytest.param('package example\n\nimport "strconv"\n\nfunc Read(text string, xs []byte) byte {\n    _ = `ordinary raw data`\n    err, parseErr := strconv.Atoi(text)\n    if parseErr != nil { return 0 }\n    return xs[err]\n}\n', False, id='real-err-with-raw-backtick-conservative-refusal'),
    pytest.param('package example\n\nimport "strconv"\n\ntype R int\ntype Tagged struct { field R"(tag)" } // err, parseErr := strconv.Atoi(text)\nfunc Read(text string, xs []byte) byte {\n    err, parseErr := strconv.Atoi(text)\n    if parseErr != nil { return 0 }\n    return xs[err]\n}\n', False, id='adjacent-tag-inline-comment-global-refusal'),

])
def test_conservative_go_err_visibility_subset_neighbors(source, expected):
    result = check_parsed_int_contract(source)
    assert result.narrowing_found is expected
    assert result.solver_status is None


@pytest.mark.parametrize("line_ending,prefix,origin_kind", [
    pytest.param("\r\n", "", "real", id="numeric-err-crlf"),
    pytest.param("\n", "// prefix\r\n" * 8, "real", id="numeric-err-mixed-crlf-prefix"),
    pytest.param("\n", "// prefix\r\n" * 64, "comment", id="comment-err-mixed-crlf-prefix"),
    pytest.param("\n", "// prefix\r\n" * 64, "string", id="string-err-mixed-crlf-prefix"),
])
def test_go_err_visibility_uses_original_lf_offsets(line_ending, prefix, origin_kind):
    real = origin_kind == "real"
    parameters = "text string, xs []byte" if real else "text string, xs []byte, err int"
    header = ["package example", 'import "strconv"', f"func Read({parameters}) byte {{"]
    # String padding makes a shifted real-origin span touch masked text;
    # code-only padding exposes shifted fake-origin spans as ordinary code.
    padding = ['    _ = "padding"'] * 8 if real else ["    _ = 1234567890"] * 8
    if real:
        origin = "    err, parseErr := strconv.Atoi(text)"
    elif origin_kind == "comment":
        origin = "    _ = 0 // err, parseErr := strconv.Atoi(text)"
    else:
        origin = '    _ = "err, parseErr := strconv.Atoi(text)"'
    trailer = (["    if parseErr != nil { return 0 }"] if real else []) + ["    return xs[err]", "}"]
    source = prefix + line_ending.join(header + padding + [origin] + trailer) + line_ending
    result = check_parsed_int_contract(source)
    assert result.narrowing_found is real
    assert result.solver_status is None
