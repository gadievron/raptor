"""Only a workflow step's own run key is an executable script unit."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import extractors
from core.testing.module_state import isolated_module_state

_PINS = ("ANALYSIS_WORKFLOW_RUN_EXPECTED_ROOT", "ANALYSIS_WORKFLOW_RUN_EXTRACTORS_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty workflow run diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


def _extract(source, api):
    if api == "direct":
        return extractors.GitHubWorkflowExtractor().extract("workflow.yml", source)
    # Route to the genuine dependency-free workflow inventory frontend.
    with isolated_module_state(extractors, {"_TS_AVAILABLE": False}):
        return extractors.extract_functions("workflow.yml", "yaml", source)


def _workflow(step):
    return 'name: Public\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n' + step


@pytest.mark.parametrize("api", ["direct", "public-workflow-fallback"])
@pytest.mark.parametrize("input_value", ["echo harmless", "|\n            echo harmless"])
def test_action_input_named_run_is_not_a_step_script(api, input_value):
    source = _workflow('      - uses: public/action@v1\n        with:\n          run: ' + input_value + '\n')
    items = _extract(source, api)
    assert [item.name for item in items] == ["job:build"]
    assert items[0].line_start == 4
    assert items[0].line_end == len(source.rstrip().splitlines())
    assert items[0].to_dict()["name"] == "job:build"


@pytest.mark.parametrize("api", ["direct", "public-workflow-fallback"])
def test_multiline_action_input_cannot_donate_a_deeper_run_key(api):
    source = _workflow('      - uses: public/action@v1\n        with:\n          script: |\n            run: echo harmless\n')
    assert [item.name for item in _extract(source, api)] == ["job:build"]


@pytest.mark.parametrize("api", ["direct", "public-workflow-fallback"])
@pytest.mark.parametrize("step", [
    '      - run: echo harmless\n',
    '      - name: real step\n        run: echo harmless\n',
    '      -   name: wider dash spacing\n          run: echo harmless\n',
    '      - name: multiline script\n        run: |\n          echo harmless\n',
])
def test_actual_step_run_key_retains_original_identity_and_span(api, step):
    source = _workflow(step)
    items = _extract(source, api)
    assert [item.name for item in items] == ["job:build", "job:build.step-1"]
    unit = items[1]
    assert unit.line_start == 7
    assert unit.line_end == len(source.rstrip().splitlines())
    assert unit.to_dict()["line_start"] == 7
    assert unit.to_dict()["line_end"] == unit.line_end


def test_filtering_nested_run_keeps_real_step_number_and_physical_span():
    source = _workflow('      - uses: public/action@v1\n        with:\n          run: echo input\n'
                       '      - name: actual script\n        run: echo real\n')
    items = _extract(source, "direct")
    assert [item.name for item in items] == ["job:build", "job:build.step-2"]
    assert items[1].line_start == 10 and items[1].line_end == 11


def test_comment_named_run_is_not_a_script():
    source = _workflow('      - uses: public/action@v1\n        # run: echo comment\n')
    assert [item.name for item in _extract(source, "direct")] == ["job:build"]


def test_nonworkflow_yaml_still_has_no_workflow_units():
    assert _extract('run: echo data\n', "direct") == []


def test_nonworkflow_language_neighbor_unchanged():
    items = extractors.GoExtractor().extract("sample.go", "package sample\nfunc Real() {}\n")
    assert [item.name for item in items] == ["Real"]


def test_diagnostic_pins_optional(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("", None), ("/unused", None), (None, "abc"), ("", "abc")])
def test_partial_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        monkeypatch.delenv(key, raising=False)
        if value is not None:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()


@pytest.mark.parametrize("api", ["direct", "public-workflow-fallback"])
def test_later_job_container_env_cannot_donate_same_column_run_to_last_step(api):
    source = _workflow('      - uses: public/action@v1\n'
                       '    container:\n      image: ubuntu\n      env:\n        run: harmless\n')
    assert [item.name for item in _extract(source, api)] == ["job:build"]


def test_own_mapping_dedent_stop_ignores_blank_and_comment_only_rows():
    source = _workflow('      - name: real script\n\n# standalone comment\n'
                       '        run: echo harmless\n')
    items = _extract(source, "direct")
    assert [item.name for item in items] == ["job:build", "job:build.step-1"]
    assert items[1].line_start == 7 and items[1].line_end == 10


def test_next_actual_step_keeps_index_order_before_unrelated_job_mapping():
    source = _workflow('      - uses: public/action@v1\n'
                       '      - name: actual script\n        run: echo real\n'
                       '    container:\n      image: ubuntu\n      env:\n        run: harmless\n')
    items = _extract(source, "direct")
    assert [item.name for item in items] == ["job:build", "job:build.step-2"]
    assert items[1].line_start == 8
    # Raw inventory span is the existing job/step scan contract, unchanged;
    # only proving the run key's own mapping extent is tightened here.
    assert items[1].line_end == len(source.rstrip().splitlines())
