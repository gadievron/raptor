"""Direct C parsed-assignment collection in the original detection-only API.

The 64-bit parsed-int width is diagnostic metadata, not C ABI or assignment
value-loss proof. Consumers remain on later physical lines.
"""
import pytest
from core.audit.condition_smt import check_parsed_int_contract


def source(rows):
    return "void Read(const char *text, const char *next, int unrelated) {\n" + "\n".join(rows) + "\n}\n"


def query(rows):
    result = check_parsed_int_contract(source(rows), consumer_widths={"consume": 32})
    assert result.solver_status is None
    return result


def assert_consumer_diagnostic(result, line):
    assert result.narrowing_found is True
    assert (result.source_type, result.dest_type) == ("parsed-int", "consume")
    assert (result.source_width, result.dest_width) == (64, 32)
    assert result.assign_line == line


@pytest.mark.parametrize('rows,consumer_line', [
    pytest.param(['int small=atoi(text);', 'consume(small);'], 3, id='single-origin'),
    pytest.param(['int wide=atoi(text);', 'int small=atoi(text);', 'consume(small);'], 4, id='split-origins'),
    pytest.param(['int wide=atoi(text); int small=atoi(text);', 'consume(wide);'], 3, id='first-origin-consumed'),
])
def test_existing_single_split_and_first_origin_admission(rows, consumer_line):
    # Must pass on unchanged API before any product correction.
    assert_consumer_diagnostic(query(rows), consumer_line)


@pytest.mark.parametrize('rows,consumer_line', [
    pytest.param(['int wide=atoi(text); int small=atoi(text);', 'consume(small);'], 3, id='second-origin'),
    pytest.param(['int small=atoi(text); int wide=atoi(text);', 'consume(wide);'], 3, id='second-origin-reverse-names'),
    pytest.param(['int first=atoi(text); int middle=atoi(text); int small=atoi(text);', 'consume(small);'], 3, id='third-origin'),
    pytest.param(['int smallish=atoi(text); int small=atoi(text);', 'consume(small);'], 3, id='prefix-name-second'),
    pytest.param(['int small=atoi(text); int small_value=atoi(text);', 'consume(small_value);'], 3, id='longer-name-second'),
    pytest.param(['int _=atoi(text); int small=atoi(text);', 'consume(small);'], 3, id='ignored-underscore-first'),
    pytest.param(['int err=atoi(text); int small=atoi(text);', 'consume(small);'], 3, id='ignored-err-first'),
    pytest.param(['    int wide = atoi(text);    int small = atoi(text);', 'consume(small);'], 3, id='indented-second'),
    pytest.param(['int wide=atoi(text);\tint small=atoi(text);', 'consume(small);'], 3, id='tab-separated'),
    pytest.param(['int wide=atoi(text); int small=atoi(next);', 'consume(small);'], 3, id='distinct-source-arguments'),
])
def test_each_direct_c_assignment_can_reach_later_consumer(rows, consumer_line):
    assert_consumer_diagnostic(query(rows), consumer_line)


@pytest.mark.parametrize('rows', [
    pytest.param(['int small=atoi(text);'], id='bare-parse'),
    pytest.param(['int wide=atoi(text); int small=atoi(text);'], id='all-unconsumed'),
    pytest.param(['int wide=atoi(text); int small=atoi(text);', 'consume(unrelated);'], id='unrelated-consumer'),
    pytest.param(['int smallish=atoi(text);', 'consume(small);'], id='prefix-consumer-distinct'),
    pytest.param(['// int small=atoi(text);', 'consume(small);'], id='full-line-comment-origin'),
    pytest.param(['  /* int small=atoi(text); */', 'consume(small);'], id='indented-comment-origin'),
    pytest.param(['int small=atoi(text);', '// consume(small);'], id='full-line-comment-consumer'),
])
def test_unconsumed_unrelated_and_full_line_noncode_have_no_diagnostic(rows):
    assert query(rows).narrowing_found is False


@pytest.mark.parametrize('rows,expected', [
    pytest.param(['int small=atoi(text);', 'if (small > 100) return;', 'consume(small);'], False, id='prior-ordering-keeps-policy'),
    pytest.param(['int small=atoi(text);', 'consume(small);', 'if (small > 100) return;'], True, id='later-ordering-not-retroactive'),
    pytest.param(['int small=atoi(text);', 'if (small == 0) return;', 'consume(small);'], True, id='equality-no-range-credit'),
    pytest.param(['int wide=atoi(text); int small=atoi(text);', 'if (small > 100) return;', 'consume(small);'], False, id='second-origin-prior-comparison'),
])
def test_existing_comparison_ordering_policy_is_preserved(rows, expected):
    assert query(rows).narrowing_found is expected



def lexical_query(rows):
    # small starts as a plain parameter. Non-code text must not create an
    # additional parsed origin; real assignments after closed spans may do so.
    text = "void Read(const char *text, int small) {\n" + "\n".join(rows) + "\n}\n"
    result = check_parsed_int_contract(text, consumer_widths={"consume": 32})
    assert result.solver_status is None
    return result


@pytest.mark.parametrize('rows', [
    pytest.param(['int wide=atoi(text); // small=atoi(text)', 'consume(small);'], id='line-comment-extra'),
    pytest.param(['int wide=atoi(text); /* small=atoi(text); */', 'consume(small);'], id='block-comment-extra'),
    pytest.param(['int wide=atoi(text); const char *note="small=atoi(text)";', 'consume(small);'], id='string-literal-extra'),
    pytest.param(['int wide=atoi(text); /*', 'int unused=atoi(text); small=atoi(text);', 'closed */', 'consume(small);'], id='multiline-block-extra-offset'),
])
def test_additional_noncode_site_does_not_fabricate_parameter_origin(rows):
    assert lexical_query(rows).narrowing_found is False


@pytest.mark.parametrize('rows,consumer_line', [
    pytest.param(['int wide=atoi(text); /* small=atoi(text); */ small=atoi(text);', 'consume(small);'], 3, id='real-after-closed-block'),
    pytest.param(['int wide=atoi(text); /*', 'padding', 'closed */ int another=atoi(text); small=atoi(text);', 'consume(small);'], 5, id='real-after-multiline-closed-block'),
    pytest.param(['int wide=atoi(text); const char *note="small=atoi(text)"; small=atoi(text);', 'consume(small);'], 3, id='real-after-closed-string'),
])
def test_real_extra_code_after_closed_spans_keeps_line_custody(rows, consumer_line):
    assert_consumer_diagnostic(lexical_query(rows), consumer_line)


@pytest.mark.parametrize('rows', [
    pytest.param(['int wide=atoi(text); small=atoi(text); /* unclosed', 'consume(small);'], id='incomplete-block'),
    pytest.param(['int wide=atoi(text); small=atoi(text); const char *note="unclosed', 'consume(small);'], id='incomplete-string'),
    pytest.param(['int wide=atoi(text); small=atoi(text); int arr<:1:>;', 'consume(small);'], id='translation-digraph'),
    pytest.param(['int wide=atoi(text); small=atoi(text); int arr??(1??);', 'consume(small);'], id='translation-trigraph'),
    pytest.param(['int wide=atoi(text); small=atoi(text); \\', 'consume(small);'], id='translation-line-splice'),
])
def test_unattested_lexical_translation_refuses_only_extra_sites(rows):
    # No clean parse or translated-source semantic claim for these inputs.
    # First real wide is unused; unverified additional sites earn no origin.
    assert lexical_query(rows).narrowing_found is False


@pytest.mark.parametrize('rows', [
    pytest.param(['int untouched=0; // small=atoi(text)', 'consume(small);'], id='first-comment-no-origin'),
    pytest.param(['const char *note="small=atoi(text)";', 'consume(small);'], id='first-string-no-origin'),
])
def test_hidden_first_spelling_does_not_create_origin(rows):
    # No admitted direct-C origin is a diagnostic admission result, not safety.
    assert lexical_query(rows).narrowing_found is False



@pytest.mark.parametrize('rows,consumer_line', [
    pytest.param(['small=atoi(text);', 'consume(small);'], 3, id='visible-first-no-comment'),
    pytest.param(['const char *note="small=atoi(text)"; small=atoi(text);', 'consume(small);'], 3, id='hidden-string-then-real-same-line'),
    pytest.param(['int untouched=0; /* small=atoi(text); */ small=atoi(text);', 'consume(small);'], 3, id='hidden-block-then-real-same-line'),
    pytest.param(['int untouched=0; // small=atoi(text)', 'small=atoi(text);', 'consume(small);'], 4, id='hidden-line-comment-then-real-next-line'),
    pytest.param(['int untouched=0; /*', 'small=atoi(text);', 'closed */ small=atoi(text);', 'consume(small);'], 5, id='hidden-multiline-then-real-line-custody'),
    pytest.param(['int untouched=0; /* é small=atoi(text); */', 'small=atoi(text);', 'consume(small);'], 4, id='unicode-comment-then-real-line-custody'),
])
def test_visible_origin_after_hidden_spelling_reaches_later_consumer(rows, consumer_line):
    # Consumer line is counted independently from the authored source rows.
    assert_consumer_diagnostic(lexical_query(rows), consumer_line)


@pytest.mark.parametrize('rows', [
    pytest.param(['small=atoi(text); /* unclosed', 'consume(small);'], id='first-real-incomplete-block'),
    pytest.param(['small=atoi(text); const char *note="unclosed', 'consume(small);'], id='first-real-incomplete-string'),
    pytest.param(['small=atoi(text); int arr<:1:>;', 'consume(small);'], id='first-real-translation-digraph'),
    pytest.param(['small=atoi(text); int arr??(1??);', 'consume(small);'], id='first-real-translation-trigraph'),
    pytest.param(['small=atoi(text); \\', 'consume(small);'], id='first-real-translation-line-splice'),
    pytest.param(['/* small=atoi(text); */ small=atoi(text);', 'consume(small);'], id='whole-line-comment-prefix-remains-refused'),
])
def test_first_site_requires_existing_complete_lexical_admission(rows):
    # Malformed/translation-sensitive inputs are deliberate refusal controls.
    # The whole-line-prefix legacy refusal also remains; False is not safety.
    assert lexical_query(rows).narrowing_found is False
