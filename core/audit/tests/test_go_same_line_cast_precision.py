"""Go assignment-cast enumeration under the diagnostic signed64 int model.

Source diagnostic controls only: no Go execution or ABI/source-safety proof.
"""
import pytest
from core.audit.condition_extraction import _get_parser
from core.audit.condition_smt import check_integer_narrowing
from core.audit.sweep import run_smt_verb_direct

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def source(body):
    return 'package sample\nimport "strconv"\n' + body + '\n'


def query(body):
    text = source(body)
    parser = _get_parser("go")
    assert parser is not None, "required Go parser unavailable"
    assert not parser.parse(text.encode()).root_node.has_error, text
    result = check_integer_narrowing(text, language="go", function_name="Read")
    assert result.solver_status is None
    return result


@pytest.mark.parametrize('body,dest_width', [
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);wide:=int64(n);small:=int8(n);_=wide;_=small}', 8, id='wide-before-small'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);wide:=int64(n);_=wide\nsmall:=int8(n);_=small}', 8, id='split-wide-small'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);m:=int8(1);wide:=int16(m);small:=int8(n);_=wide;_=small}', 8, id='unrelated-first-cast'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);small:=int8(n);wide:=int64(n);_=small;_=wide}', 8, id='unsafe-first-retained'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);wide:=int64(n);small:=int16(n);_=wide;_=small}', 16, id='wide-before-short'),
    pytest.param('func Read(text string){m,_:=strconv.Atoi(text);n,_:=strconv.Atoi(text);small:=int8(n);_=m;_=small}', 8, id='second-origin-n'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);m,_:=strconv.Atoi(text);small:=int8(m);_=n;_=small}', 8, id='second-origin-m'),
    pytest.param('func Read(text string){m,_:=strconv.Atoi(text);n,_:=strconv.Atoi(text);_=m\nsmall:=int8(n);_=small}', 8, id='second-origin-split-cast'),
    pytest.param('func Read(text string){m,_:=strconv.Atoi(text);n,_:=strconv.Atoi(text);p,_:=strconv.Atoi(text);small:=int8(p);_=m;_=n;_=small}', 8, id='third-origin-independent'),
    pytest.param('func Read(text string){number,_:=strconv.Atoi(text);n,_:=strconv.Atoi(text);small:=int8(n);_=number;_=small}', 8, id='prefix-origins-independent'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);{n:=int8(1);wide:=int16(n);_=wide};small:=int8(n);_=small}', 8, id='shadow-widening-before-outer-small'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);first:=int16(n);second:=int8(n);_=first;_=second}', 16, id='first-unsafe-source-order'),
])
def test_every_assignment_cast_and_origin_is_considered(body, dest_width):
    result = query(body)
    assert result.narrowing_found is True
    assert (result.source_width, result.dest_width) == (64, dest_width)
    # Elementary range neighbor, not a copied detector or source execution oracle.
    maximum = (1 << (dest_width - 1)) - 1
    assert maximum + 1 <= (1 << 63) - 1


@pytest.mark.parametrize('body', [
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);a:=int64(n);b:=int64(n);_=a;_=b}', id='allwide-same-line'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);a:=int64(n);_=a\nb:=int64(n);_=b}', id='allwide-split'),
    pytest.param('func Read(n int8,text string){other,_:=strconv.Atoi(text);wide:=int16(n);_=other;_=wide}', id='unrelated-origin-widening'),
    pytest.param('func Other(text string){n,_:=strconv.Atoi(text);_=n}\nfunc Read(n int8){wide:=int16(n);_=wide}', id='other-function-origin'),
    pytest.param('func Read(n int8,text string){{n,_:=strconv.Atoi(text);_=n}\nwide:=int16(n);_=wide}', id='expired-inner-origin'),
    pytest.param('func Read(n int8,text string){wide:=int16(n);_=wide;{n,_:=strconv.Atoi(text);_=n}}', id='future-inner-origin'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);_=n;{n:=int8(1);wide:=int16(n);_=wide}}', id='shadow-widening'),
    pytest.param('func Read(n int8,text string){number,_:=strconv.Atoi(text);wide:=int16(n);_=number;_=wide}', id='prefix-name-not-origin'),
])
def test_fitting_or_unrelated_origins_do_not_create_candidates(body):
    assert query(body).narrowing_found is False


@pytest.mark.parametrize('body,expected', [
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);if n>=-128 && n<=127 {a:=int8(n);_=a}}', False, id='guarded-only'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);if n>=-128 {a:=int8(n);_=a}}', True, id='incomplete-guard'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);if n < -128 || n > 127 {return};small:=int8(n);_=small}', False, id='full-exit-guard-no-intervening-call'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);if n < -128 {return};wide:=int64(n);small:=int8(n);_=wide;_=small}', True, id='incomplete-exit-guard-wide-first'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);if n>=-128 && n<=127 {a:=int8(n);_=a};b:=int8(n);_=b}', True, id='guarded-inside-outside-ambiguous'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);b:=int8(n);_=b;if n>=-128 && n<=127 {a:=int8(n);_=a}}', True, id='outside-before-guarded-ambiguous'),
])
def test_original_guard_policy_and_duplicate_site_refusal(body, expected):
    # Duplicate same-line same-name/type calls retain conservative refusal.
    # No precise attribution to the outside cast is asserted.
    assert query(body).narrowing_found is expected


@pytest.mark.parametrize('declaration', [
    pytest.param('type int8 int64', id='defined-type'),
    pytest.param('type int8 = int64', id='type-alias'),
    pytest.param('func int16(n int8) int64{return int64(n)}', id='conversion-name-function'),
])
def test_existing_unknown_builtin_identity_remains_diagnostic(declaration):
    body = declaration + "\n" + 'func Read(n int8,text string){{n,_:=strconv.Atoi(text);_=n}\nwide:=int16(n);_=wide}'
    assert query(body).narrowing_found is True


@pytest.mark.parametrize('body,expected', [
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);wide:=int64(n);small:=int8(n);_=wide;_=small}', True, id='wide-before-small'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);wide:=int64(n);_=wide\nsmall:=int8(n);_=small}', True, id='split-wide-small'),
    pytest.param('func Read(text string){m,_:=strconv.Atoi(text);n,_:=strconv.Atoi(text);small:=int8(n);_=m;_=small}', True, id='second-origin-n'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);small:=int8(n);wide:=int64(n);_=small;_=wide}', True, id='unsafe-first'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);a:=int64(n);b:=int64(n);_=a;_=b}', False, id='allwide'),
    pytest.param('func Read(n int8,text string){number,_:=strconv.Atoi(text);wide:=int16(n);_=number;_=wide}', False, id='prefix-name'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);if n>=-128 && n<=127 {a:=int8(n);_=a}}', False, id='guarded-only'),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);if n>=-128 && n<=127 {a:=int8(n);_=a};b:=int8(n);_=b}', True, id='ambiguous-inside-outside'),
])
def test_named_original_sweep_path(body, expected):
    query(body)
    result = run_smt_verb_direct(
        file_path="sample.go", function_name="Read", verb="check-integer-narrowing",
        source=source(body), hypothesis="Integer conversion narrows parsed input.")
    assert result.details["narrowing_found"] is expected
    assert result.details.get("solver_status") is None
    assert result.outcome == ("confirmed" if expected else "inconclusive")



@pytest.mark.parametrize("body,named,expected", [
    pytest.param('func Read(n int8,text string){{n,_:=strconv.Atoi(text);_=n};é:=int64(0);wide:=int16(n);_=é;_=wide}', False, False, id='two-byte-safe-only-unnamed'),
    pytest.param('func Read(n int8,text string){{n,_:=strconv.Atoi(text);_=n};é:=int64(0);wide:=int16(n);_=é;_=wide}', True, False, id='two-byte-safe-only-named'),
    pytest.param('func Read(n int8,text string){{n,_:=strconv.Atoi(text);_=n};é:=int64(0);wide:=int16(n);parsed,_:=strconv.Atoi(text);small:=int8(parsed);_=small;_=é;_=wide}', False, True, id='two-byte-later-unsafe-unnamed'),
    pytest.param('func Read(n int8,text string){{n,_:=strconv.Atoi(text);_=n};é:=int64(0);wide:=int16(n);parsed,_:=strconv.Atoi(text);small:=int8(parsed);_=small;_=é;_=wide}', True, True, id='two-byte-later-unsafe-named'),
    pytest.param('func Read(n int8,text string){{n,_:=strconv.Atoi(text);_=n};值:=int64(0);wide:=int16(n);_=值;_=wide}', False, False, id='three-byte-safe-only-unnamed'),
    pytest.param('func Read(n int8,text string){{n,_:=strconv.Atoi(text);_=n};值:=int64(0);wide:=int16(n);_=值;_=wide}', True, False, id='three-byte-safe-only-named'),
    pytest.param('func Read(n int8,text string){{n,_:=strconv.Atoi(text);_=n};值:=int64(0);wide:=int16(n);parsed,_:=strconv.Atoi(text);small:=int8(parsed);_=small;_=值;_=wide}', False, True, id='three-byte-later-unsafe-unnamed'),
    pytest.param('func Read(n int8,text string){{n,_:=strconv.Atoi(text);_=n};值:=int64(0);wide:=int16(n);parsed,_:=strconv.Atoi(text);small:=int8(parsed);_=small;_=值;_=wide}', True, True, id='three-byte-later-unsafe-named'),

])
def test_utf8_per_cast_column_keeps_lossless_binding(body, named, expected):
    text = source(body)
    # The identifier precedes the fitting cast on its physical line.
    # Parser columns and the existing call index use UTF-8 bytes.
    cast_line = next(line for line in text.splitlines() if "wide:=int16(n)" in line)
    prefix = cast_line[:cast_line.index("int16(n)")]
    assert len(prefix.encode("utf-8")) > len(prefix)
    parser = _get_parser("go")
    assert parser is not None, "required Go parser unavailable"
    assert not parser.parse(text.encode()).root_node.has_error, text
    result = check_integer_narrowing(
        text, language="go", function_name="Read" if named else None)
    assert result.narrowing_found is expected
    assert result.solver_status is None
    if expected:
        # Never mistake the fitting earlier int16(n) for the later real cast.
        assert (result.source_width, result.dest_type, result.dest_width) == (64, "int8", 8)


@pytest.mark.parametrize("body,expected", [
    pytest.param('func Read(n int8,text string){{n,_:=strconv.Atoi(text);_=n};é:=int64(0);wide:=int16(n);_=é;_=wide}', False, id='two-byte-safe-only'),
    pytest.param('func Read(n int8,text string){{n,_:=strconv.Atoi(text);_=n};é:=int64(0);wide:=int16(n);parsed,_:=strconv.Atoi(text);small:=int8(parsed);_=small;_=é;_=wide}', True, id='two-byte-later-unsafe'),
    pytest.param('func Read(n int8,text string){{n,_:=strconv.Atoi(text);_=n};值:=int64(0);wide:=int16(n);_=值;_=wide}', False, id='three-byte-safe-only'),
    pytest.param('func Read(n int8,text string){{n,_:=strconv.Atoi(text);_=n};值:=int64(0);wide:=int16(n);parsed,_:=strconv.Atoi(text);small:=int8(parsed);_=small;_=值;_=wide}', True, id='three-byte-later-unsafe'),

])
def test_utf8_per_cast_column_original_named_sweep(body, expected):
    # The original API invocation is the same case subject, not a prewarm.
    query_result = query(body)
    assert query_result.narrowing_found is expected
    if expected:
        assert (query_result.dest_type, query_result.dest_width) == ("int8", 8)
    result = run_smt_verb_direct(
        file_path="sample.go", function_name="Read", verb="check-integer-narrowing",
        source=source(body), hypothesis="Integer conversion narrows parsed input.")
    assert result.details["narrowing_found"] is expected
    assert result.details.get("solver_status") is None
    assert result.outcome == ("confirmed" if expected else "inconclusive")
    if expected:
        assert (result.details["dest_type"], result.details["dest_width"]) == ("int8", 8)
