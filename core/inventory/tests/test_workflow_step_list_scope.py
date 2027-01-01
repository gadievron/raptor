"""Job display data cannot restart an already-ended workflow steps sequence."""
import pytest

from core.inventory.extractors import GitHubWorkflowExtractor


PREFIX = 'name: Display\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n'


def _units(text):
    return GitHubWorkflowExtractor().extract('workflow.yml', text)


def test_job_name_scalar_cannot_mint_another_executable_step():
    text = PREFIX + '      - uses: public/action@v1\n    name: |\n      - run: echo plain display text\n'
    result = _units(text)
    assert [item.name for item in result] == ['job:build'], 'job name scalar minted a workflow script step'
    assert (result[0].line_start, result[0].line_end) == (4, 9)


@pytest.mark.parametrize('style', ['|', '>', '|-', '>-'])
def test_literal_and_folded_name_data_do_not_restart_steps(style):
    text = PREFIX + '      - uses: public/action@v1\n    name: ' + style + '\n      - run: echo display\n      - run: echo still display\n'
    assert [item.name for item in _units(text)] == ['job:build']


def test_actual_run_keeps_its_legacy_raw_span_through_later_name_data():
    text = PREFIX + '      - run: echo real\n    name: |\n      - run: echo display\n'
    result = _units(text)
    assert [item.name for item in result] == ['job:build', 'job:build.step-1']
    assert (result[1].line_start, result[1].line_end) == (7, 9)


def test_following_real_step_before_sibling_key_keeps_number_and_span():
    text = PREFIX + ('      - uses: public/action@v1\n'
                     '      - name: actual script\n        run: echo real\n'
                     '    name: |\n      - run: echo display\n')
    result = _units(text)
    assert [item.name for item in result] == ['job:build', 'job:build.step-2']
    assert (result[1].line_start, result[1].line_end) == (8, 11)


def test_blank_and_standalone_comments_do_not_end_real_steps():
    text = PREFIX + ('      - uses: public/action@v1\n\n# standalone YAML comment\n'
                     '      - name: actual script\n        # run: comment\n        run: echo real\n')
    result = _units(text)
    assert [item.name for item in result] == ['job:build', 'job:build.step-2']
    assert (result[1].line_start, result[1].line_end) == (10, 12)


def test_indentless_valid_sequence_stops_at_sibling_mapping_key():
    text = PREFIX + '    - run: echo real\n    name: |\n      - run: echo display\n'
    result = _units(text)
    assert [item.name for item in result] == ['job:build', 'job:build.step-1']
    assert (result[1].line_start, result[1].line_end) == (7, 9)


def test_sibling_container_mapping_blocks_later_scalar_lookalikes():
    text = PREFIX + ('      - uses: public/action@v1\n'
                     '    container:\n      image: ubuntu\n'
                     '    name: |\n      - run: echo display\n')
    assert [item.name for item in _units(text)] == ['job:build']


def test_next_job_starts_its_own_real_step_sequence():
    text = PREFIX + ('      - uses: public/action@v1\n'
                     '    name: |\n      - run: echo display\n'
                     '  next:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo real\n')
    result = _units(text)
    assert [item.name for item in result] == ['job:build', 'job:next', 'job:next.step-1']
    assert (result[0].line_start, result[0].line_end) == (4, 9)
    assert (result[2].line_start, result[2].line_end) == (13, 13)


def test_own_mapping_run_filter_still_refuses_nested_action_input():
    text = PREFIX + '      - uses: public/action@v1\n        with:\n          run: echo input\n'
    assert [item.name for item in _units(text)] == ['job:build']
