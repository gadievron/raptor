"""Go narrowing diagnostics require the current lexical parsed origin."""
import pytest
from core.audit.condition_extraction import _get_parser
from core.audit.condition_smt import check_integer_narrowing
from core.audit.sweep import run_smt_verb_direct

SAFE = [
    pytest.param('func Other(text string){n,_:=strconv.Atoi(text);_ = n}\nfunc Read(n int8){wide:=int16(n);_ = wide}', id="other-function"),
    pytest.param('func Read(n int8,text string){{n,_:=strconv.Atoi(text);_ = n}\nwide:=int16(n);_ = wide}', id="expired-inner"),
    pytest.param('func Read(n int8,text string){wide:=int16(n);_ = wide;\n{n,_:=strconv.Atoi(text);_ = n}}', id="future-inner"),
    pytest.param('func Read(n int8,text string){wide:=int16(n);_ = wide; {n,_:=strconv.Atoi(text);_ = n}}', id="future-same-line"),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);_ = n; {n:=int8(1);wide:=int16(n);_ = wide}}', id="shadow-widening"),
    pytest.param('func Read(n int8,text string){number,_:=strconv.Atoi(text);_ = number; wide:=int16(n);_ = wide}', id="prefix-name"),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);_ = n; {n:=int8(1);\nwide:=int16(n);_ = wide}}', id="split-shadow-widening"),
]
REAL = [
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);small:=int16(n);_ = small}', id="same-line-origin"),
    pytest.param('func Read(n int8,text string){{n,_:=strconv.Atoi(text);small:=int16(n);_ = small}}', id="inner-real"),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text); {n:=int8(1);_ = n}\nsmall:=int16(n);_ = small}', id="outer-after-shadow"),
    pytest.param('func Read(text string){number,_:=strconv.Atoi(text);small:=int16(number);_ = small}', id="full-prefix-name"),
]

def source(body):
    return "package sample\n" + body + "\n"

@pytest.mark.parametrize("body", SAFE)
@pytest.mark.parametrize("named", [False, True], ids=["unnamed", "named"])
def test_expired_or_unrelated_origin_does_not_create_narrowing(body, named):
    assert _get_parser("go") is not None
    result = check_integer_narrowing(source(body), language="go", function_name="Read" if named else None)
    assert not result.narrowing_found, result
    assert result.solver_status is None

@pytest.mark.parametrize("body", REAL)
def test_visible_parsed_origin_still_reports_diagnostic(body):
    assert _get_parser("go") is not None
    result = check_integer_narrowing(source(body), language="go", function_name="Read")
    assert result.narrowing_found, result
    assert (result.source_width, result.dest_width) == (64, 16)
    assert result.solver_status is None

@pytest.mark.parametrize("guard,expected", [
    ("if n < -32768 || n > 32767 {return}", False),
    ("if n < -32768 {return}", True),
], ids=["full-guard", "incomplete-guard"])
def test_original_guard_policy_remains(guard, expected):
    assert _get_parser("go") is not None
    text = source('func Read(text string){n,_:=strconv.Atoi(text);\n' + guard + '\nsmall:=int16(n);_ = small}')
    assert check_integer_narrowing(text, language="go", function_name="Read").narrowing_found is expected

@pytest.mark.fresh_process  # Launches a guarded child, which seals this process.
@pytest.mark.parametrize("body,expected", [(SAFE[1].values[0], False), (REAL[1].values[0], True)],
                         ids=["expired-inner", "real-inner"])
def test_named_original_sweep_path(body, expected):
    assert _get_parser("go") is not None
    result = run_smt_verb_direct(file_path="sample.go", function_name="Read", verb="check-integer-narrowing",
                                 source=source(body), hypothesis="Integer conversion narrows parsed input.")
    assert result.details["narrowing_found"] is expected, result

def test_unavailable_parser_retains_lexical_diagnostic(monkeypatch):
    monkeypatch.setattr("core.audit.condition_extraction._get_parser", lambda *args: None)
    result = check_integer_narrowing(source(REAL[0].values[0]), language="go")
    assert result.narrowing_found and result.solver_status is None


@pytest.mark.parametrize("body,expected,named", [
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text); run:=func(){small:=int16(n);_ = small};_ = run}', True, False,
                 id="captured-outer"),
    pytest.param('func Read(text string){n,_:=strconv.Atoi(text);_ = n; run:=func(n int8){wide:=int16(n);_ = wide};_ = run}', False, True,
                 id="closure-parameter-shadow"),
    pytest.param('func Read(n int8,text string,tag int){switch tag {case 0: n,_:=strconv.Atoi(text);_ = n\ncase 1: wide:=int16(n);_ = wide}}', False, True,
                 id="switch-sibling-case"),
    pytest.param('func Read(n int8,text string,ready,other <-chan int){select {case <-ready: n,_:=strconv.Atoi(text);_ = n\ncase <-other: wide:=int16(n);_ = wide}}', False, True,
                 id="select-sibling-clause"),
    pytest.param('func Read(text string,tag int){switch tag {case 0: n,_:=strconv.Atoi(text);small:=int16(n);_ = small}}', True, True,
                 id="switch-same-case"),
    pytest.param('func Read(text string,ready <-chan int){select {case <-ready: n,_:=strconv.Atoi(text);small:=int16(n);_ = small}}', True, True,
                 id="select-same-clause"),
])
def test_clause_and_closure_origin_identity(body, expected, named):
    assert _get_parser("go") is not None
    result = check_integer_narrowing(source(body), language="go", function_name="Read" if named else None)
    assert result.narrowing_found is expected, result
    assert result.solver_status is None


@pytest.mark.parametrize("declaration", [
    pytest.param("type int8 int64", id="defined-type"),
    pytest.param("type int8 = int64", id="type-alias"),
    pytest.param("func int16(n int8) int64{return int64(n)}", id="conversion-name-function"),
])
@pytest.mark.parametrize("named", [False, True], ids=["unnamed", "named"])
def test_unknown_builtin_identity_retains_diagnostic(declaration, named):
    assert _get_parser("go") is not None
    text = source(declaration + "\n" + SAFE[1].values[0])
    result = check_integer_narrowing(text, language="go", function_name="Read" if named else None)
    assert result.narrowing_found, result
    assert result.solver_status is None



def test_named_probe_excludes_nested_closure_conversion():
    assert _get_parser("go") is not None
    body = 'func Read(text string){n,_:=strconv.Atoi(text); run:=func(){small:=int16(n);_ = small};_ = run}'
    result = check_integer_narrowing(source(body), language="go", function_name="Read")
    assert not result.narrowing_found, result
    assert result.solver_status is None
