"""Direct C parse origins distinguish a member from an independent scalar.

Original API characterization only; no C width/safety, pointer or native proof.
"""
import pytest
from core.audit.condition_smt import check_parsed_int_contract


def source(rows):
    return ("int atoi(const char *);\nvoid consume(int);\n"
            "struct Cell { int x; int x_more; };\n"
            "void Read(const char *text, struct Cell s, int x, int x_more) {\n"
            + "\n".join(rows) + "\n}\n")


@pytest.mark.parametrize("rows,expected", [
    pytest.param(['s.x = atoi(text);', 'consume(x);'], False, id='member-does-not-parse-scalar'),
    pytest.param(['x = atoi(text);', 'consume(x);'], True, id='plain-scalar-admission'),
    pytest.param(['s.x = atoi(text);'], False, id='member-unconsumed'),
    pytest.param(['x = atoi(text);'], False, id='plain-scalar-unconsumed'),
    pytest.param(['s.x_more = atoi(text);', 'consume(x);'], False, id='member-longer-name'),
    pytest.param(['s.x = atoi(text);', 'consume(x_more);'], False, id='consumer-longer-name'),
    pytest.param(['int marker=0; /* s.x = atoi(text); */', 'consume(x);'], False, id='comment-member-spelling'),
    pytest.param(['const char *note="s.x = atoi(text);";', 'consume(x);'], False, id='string-member-spelling'),
    pytest.param(['const char *note="x = atoi(text);";', 'consume(x);'], False, id='string-plain-spelling'),
    pytest.param(['s.x = atoi(text); x = atoi(text);', 'consume(x);'], True, id='member-then-real-scalar'),

])
def test_original_api_respects_scalar_lhs_identity(rows, expected):
    result = check_parsed_int_contract(source(rows), consumer_widths={"consume": 32})
    assert result.narrowing_found is expected
    assert result.solver_status is None


# Additional fixed-only lexical compatibility controls; the original ten-case
# file prefix remains byte-for-byte unchanged and stays paired with baseline.
@pytest.mark.parametrize("rows,expected", [
    pytest.param(['s . x = atoi(text);', 'consume(x);'], False, id='spaced-dot'),
    pytest.param(['s. /* gap */ x = atoi(text);', 'consume(x);'], False, id='block-comment-separation'),
    pytest.param(['s.', 'x = atoi(text);', 'consume(x);'], False, id='newline-separation'),
    pytest.param(['s. // gap', 'x = atoi(text);', 'consume(x);'], False, id='line-comment-newline-separation'),
    pytest.param(['s. /* gap', 'tail */ x = atoi(text);', 'consume(x);'], False, id='multiline-comment-separation'),
    pytest.param(['int marker=0; // previous .', 'x = atoi(text);', 'consume(x);'], True, id='scalar-after-previous-comment-dot'),
    pytest.param(['int marker=0; /* previous . */ x = atoi(text);', 'consume(x);'], True, id='scalar-after-same-line-block-comment'),

])
def test_dot_selected_assignee_lexical_neighbors_fixed_only(rows, expected):
    result = check_parsed_int_contract(source(rows), consumer_widths={"consume": 32})
    assert result.narrowing_found is expected
    assert result.solver_status is None
