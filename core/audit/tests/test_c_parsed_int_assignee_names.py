"""Direct C parsed-value origins use C assignee names, not Go error roles.

Detection metadata only: parsed-int64 and supplied consume32 do not prove
C storage widths, assignment loss, source safety or native satisfiability.
"""
import pytest
from core.audit.condition_smt import check_parsed_int_contract


def source(rows, parameter=None):
    extra = "" if parameter is None else ", int " + parameter
    return ("#include <stdlib.h>\nvoid consume(int value);\n"
            "void Read(const char *text, int *values" + extra + ") {\n"
            + "\n".join(rows) + "\n}\n")


def query(rows, parameter=None):
    result = check_parsed_int_contract(
        source(rows, parameter), consumer_widths={"consume": 32})
    assert result.solver_status is None
    return result


@pytest.mark.parametrize('name,consumer', [
    pytest.param('err', 'call', id='err-call'),
    pytest.param('err', 'index', id='err-index'),
    pytest.param('_', 'call', id='_-call'),
    pytest.param('_', 'index', id='_-index'),
    pytest.param('n', 'call', id='n-call'),
    pytest.param('n', 'index', id='n-index'),
    pytest.param('err_count', 'call', id='err_count-call'),
    pytest.param('err_count', 'index', id='err_count-index'),
    pytest.param('error', 'call', id='error-call'),
    pytest.param('error', 'index', id='error-index'),
    pytest.param('_count', 'call', id='_count-call'),
    pytest.param('_count', 'index', id='_count-index'),
])
def test_ordinary_c_assignee_names_reach_supported_later_consumers(name, consumer):
    use = f"consume({name});" if consumer == "call" else f"int item=values[{name}];"
    result = query([f"int {name}=atoi(text);", use])
    assert result.narrowing_found is True
    assert result.source_type == "parsed-int" and result.source_width == 64
    assert result.dest_type == ("consume" if consumer == "call" else "index")
    assert result.dest_width == (32 if consumer == "call" else 0)
    assert result.assign_line == 5


@pytest.mark.parametrize('name', [
    pytest.param('err', id='bare-err'),
    pytest.param('_', id='bare-_'),
    pytest.param('n', id='bare-n'),
])
def test_unconsumed_parse_is_not_a_consumer_diagnostic(name):
    assert query([f"int {name}=atoi(text);"]).narrowing_found is False


@pytest.mark.parametrize('name', [
    pytest.param('err', id='ordering-err'),
    pytest.param('_', id='ordering-_'),
    pytest.param('n', id='ordering-n'),
])
def test_existing_prior_ordering_policy_is_preserved(name):
    result = query([f"int {name}=atoi(text);", f"if ({name} > 100) return;", f"consume({name});"])
    assert result.narrowing_found is False


@pytest.mark.parametrize('name,kind', [
    pytest.param('err', 'comment', id='err-comment'),
    pytest.param('err', 'string', id='err-string'),
    pytest.param('_', 'comment', id='_-comment'),
    pytest.param('_', 'string', id='_-string'),
])
def test_noncode_does_not_create_origin_for_plain_parameter(name, kind):
    line = (f"int marker=0; // {name}=atoi(text)" if kind == "comment"
            else f'const char *note="{name}=atoi(text)";')
    assert query([line, f"consume({name});"], parameter=name).narrowing_found is False


@pytest.mark.parametrize('name,kind', [
    pytest.param('err', 'incomplete', id='err-incomplete'),
    pytest.param('err', 'digraph', id='err-digraph'),
    pytest.param('_', 'incomplete', id='_-incomplete'),
    pytest.param('_', 'digraph', id='_-digraph'),
])
def test_existing_incomplete_and_translation_unknown_admission_refuses(name, kind):
    # Refusal inputs need no clean parse or translated-source semantic claim.
    suffix = ' const char *note="unterminated' if kind == "incomplete" else " int arr<:1:>;"
    assert query([f"int {name}=atoi(text);" + suffix, f"consume({name});"]).narrowing_found is False


@pytest.mark.parametrize('origin,used', [
    pytest.param('err_count', 'err', id='longer-err-count'),
    pytest.param('error', 'err', id='longer-error'),
    pytest.param('_count', '_', id='longer-underscore'),
    pytest.param('err', 'error', id='shorter-err'),
])
def test_complete_variable_tokens_keep_prefix_names_distinct(origin, used):
    assert query([f"int {origin}=atoi(text);", f"consume({used});"], parameter=used).narrowing_found is False


@pytest.mark.parametrize('name', [
    pytest.param('err', id='equality-err'),
    pytest.param('_', id='equality-_'),
])
def test_equality_does_not_supply_range_credit(name):
    result = query([f"int {name}=atoi(text);", f"if ({name} == 0) return;", f"consume({name});"])
    assert result.narrowing_found is True
    assert (result.source_type, result.dest_type, result.source_width, result.dest_width) == ("parsed-int", "consume", 64, 32)


@pytest.mark.parametrize('name', ['err', '_'], ids=['err', 'underscore'])
@pytest.mark.parametrize('endings', ['crlf-prefix', 'mixed-prefix'], ids=['crlf', 'mixed'])
def test_c_assignee_visible_origin_after_crlf_prefix(name, endings):
    rows = [
        f"int pad{index}=0;" + ("\r" if endings == 'crlf-prefix' or index % 2 == 0 else "")
        for index in range(24)
    ]
    rows.extend([f"int {name}=atoi(text);\r", f"consume({name});"])
    result = query(rows)
    assert result.narrowing_found is True
    assert (result.source_type, result.dest_type, result.source_width, result.dest_width) == (
        'parsed-int', 'consume', 64, 32,
    )


@pytest.mark.parametrize('name', ['err', '_'], ids=['err', 'underscore'])
@pytest.mark.parametrize('endings', ['crlf-prefix', 'mixed-prefix'], ids=['crlf', 'mixed'])
@pytest.mark.parametrize('kind', ['comment', 'string'], ids=['comment', 'string'])
def test_c_assignee_noncode_after_crlf_prefix_is_not_an_origin(name, endings, kind):
    rows = [
        f"int pad{index}=0;" + ("\r" if endings == 'crlf-prefix' or index % 2 == 0 else "")
        for index in range(24)
    ]
    fake = (f"int marker=0; // {name}=atoi(text)" if kind == 'comment'
            else f'const char *note="{name}=atoi(text)";')
    rows.extend([fake + "\r", f"consume({name});"])
    assert query(rows, parameter=name).narrowing_found is False
