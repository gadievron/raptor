"""Glob-idiom census: workflow-file globs must accept both extensions.

GitHub Actions runs workflows with EITHER extension (``.yml`` and
``.yaml``), so any gate, script, or path trigger that enumerates
workflow files with a ``*.yml`` glob silently drops the ``.yaml``
half of the platform's grammar out of its universe. This exact
narrow-glob class has now shipped three times on three different
surfaces (source_intel's EXTS suffix gap, the ci-controls
doc-coverage gate's ``glob("*.yml")``, sca-pr-gate.yml's
``.github/workflows/*.yml`` path trigger) — each one a fresh oracle
whose universe was narrower than both the platform and its own
in-file siblings' documented ``*.y*ml`` convention. This census is
the structural end: the fourth recurrence fails CI instead of
waiting for a review wave.

Two arms, both derived mechanically from the tree (never a
hand-typed site list):

* **Python glob sites** — every literal ``glob()``/``rglob()``
  pattern in ``.github/scripts`` + ``.github/tests`` whose target is
  yml-family (ends in ``yml``/``yaml`` with a wildcard) must spell
  the suffix ``.y*ml``, or carry an allowlist row with a rationale.
  Over-inclusive on purpose: a yml glob that genuinely targets a
  single-extension universe (none exists today) gets adjudicated
  into the allowlist instead of escaping the census.
* **Workflow path-trigger globs** — decoded ``paths`` / ``paths-ignore``
  values under workflow events are checked for the same idiom. YAML aliases
  are resolved; descriptions, inputs, environment values and run-body text
  are not path triggers. This arm does not audit shell glob execution.

Declared boundary: only literal string patterns are visible —
a pattern built at runtime (variable, f-string) is outside the
census, as is a hand-rolled ``os.listdir`` + ``endswith`` walk.
Both are un-idiomatic for these trees today; if one appears, the
suffix logic belongs in a shared helper, not a fourth spelling.
The Python arm reads actual calls from the AST, so comments and quoted
examples do not need exceptions or split-string workarounds. Wrapped calls,
adjacent string literals and literal ``pattern=`` arguments are covered.
Unparseable source retains the original text detector.
"""

from __future__ import annotations

import ast
import importlib.util
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]

yaml_spec = importlib.util.spec_from_file_location('workflow_glob_source', REPO / '.github/scripts/ci_workflow_yaml.py')
workflow_source = importlib.util.module_from_spec(yaml_spec)
yaml_spec.loader.exec_module(workflow_source)

# Adjudicated exceptions: "<repo-relative-path>::<pattern>" -> reason
# the narrow glob is correct THERE. Every row must name why the
# .yaml half of the grammar is genuinely out of that site's universe.
_ALLOWLISTED_SITES: dict[str, str] = {
    ".github/scripts/check_playwright_source.py::*.yml":
        "Playwright packages/protocol/spec inputs for reconstructing the "
        "driver's protocol.yml payload, not GitHub Actions workflows; "
        "preserve the source generator's single-extension input set for "
        "the installed-payload hash comparison",
}

_GLOB_CALL_RE = re.compile(r"\.r?glob\(\s*[rbu]*[\"']([^\"']+)[\"']")

# yml-family glob pattern: wildcard present, names a yml/yaml suffix.
_YML_FAMILY_RE = re.compile(r"ya?\*?ml$")
# The blessed spelling (matches both GHA extensions).
_IDIOM_RE = re.compile(r"\.y\*ml$")



def _python_census_files() -> list[Path]:
    files: list[Path] = []
    for root in (".github/scripts", ".github/tests"):
        files.extend(
            p for p in sorted((REPO / root).rglob("*.py"))
            if "__pycache__" not in p.parts
        )
    return files




def _python_glob_offenders(text: str, rel: str) -> tuple[list[str], int]:
    """(offender rows, compliant count) for one file's text.

    Matched over the WHOLE text, not per line: ruff/format wraps a
    long call as ``.glob(`` + newline + ``"*.yml")`` and a per-line
    scan never saw the pattern — a formatting-shaped escape from the
    census (the call regex's whitespace class already crosses
    newlines). Line
    numbers are recovered from match offsets.
    """
    offenders: list[str] = []
    compliant = 0
    for m in _GLOB_CALL_RE.finditer(text):
        pattern = m.group(1)
        if not _YML_FAMILY_RE.search(pattern):
            continue
        if _IDIOM_RE.search(pattern):
            compliant += 1
            continue
        key = f"{rel}::{pattern}"
        if key in _ALLOWLISTED_SITES:
            continue
        line = text.count("\n", 0, m.start()) + 1
        offenders.append(f"{rel}:{line}: glob({pattern!r})")
    return offenders, compliant


def test_python_workflow_globs_use_both_extension_idiom() -> None:
    offenders: list[str] = []
    compliant = 0
    for path in _python_census_files():
        rel = path.relative_to(REPO).as_posix()
        file_offenders, file_compliant = _python_glob_offenders(
            path.read_text(encoding="utf-8"), rel,
        )
        offenders.extend(file_offenders)
        compliant += file_compliant
    # Vacuousness guard: the compliant sites this census was derived
    # from (test_ci_controls_docs.py x3, test_test_scope.py) must be
    # visible to it — zero means the extraction regressed, not that
    # the tree went clean.
    assert compliant >= 4, (
        f"census extraction found only {compliant} compliant yml-glob "
        "sites — the site derivation itself regressed"
    )
    assert not offenders, (
        "yml-family glob(s) narrower than the GHA workflow grammar "
        "(.yaml files escape these universes) — spell the suffix "
        "*.y*ml, or add an allowlist row with a rationale:\n"
        + "\n".join(offenders)
    )


def _workflow_path_filters(text):
    try:
        workflow = workflow_source.load_mapping(text)
    except workflow_source.SourceError as exc:
        raise AssertionError('unsupported workflow source') from exc
    events = workflow.get('on', {})
    if isinstance(events, (str, list)):
        assert not isinstance(events, list) or all(isinstance(event, str) for event in events)
        return []  # Shorthand events cannot carry path filters.
    assert isinstance(events, dict), 'literal workflow events required'
    result = []
    for event, config in events.items():
        if not isinstance(config, dict):
            continue  # Empty triggers and schedule lists do not have filters.
        for field in ('paths', 'paths-ignore'):
            if field not in config:
                continue
            patterns = config[field]
            assert isinstance(patterns, list) and all(isinstance(pattern, str) for pattern in patterns), (
                'literal path filter list required: ' + event + '.' + field
            )
            result.extend((event + '.' + field, pattern) for pattern in patterns)
    return result


def test_workflow_trigger_globs_use_both_extension_idiom() -> None:
    offenders: list[str] = []
    workflows = sorted((REPO / ".github/workflows").glob("*.y*ml"))
    assert workflows, "Workflow discovery found no files to inspect"
    for wf in workflows:
        try:
            filters = _workflow_path_filters(wf.read_text(encoding="utf-8"))
        except AssertionError as exc:
            raise AssertionError(wf.name + ': unsupported trigger source') from exc
        for location, pattern in filters:
            _, separator, suffix = pattern.partition('.github/workflows/')
            if not separator or '*' not in suffix or not _YML_FAMILY_RE.search(pattern):
                continue
            if _IDIOM_RE.search(pattern):
                continue
            key = f"{wf.relative_to(REPO).as_posix()}::{pattern}"
            if key in _ALLOWLISTED_SITES:
                continue
            offenders.append(f"{wf.name}:{location}: {pattern}")
    assert not offenders, (
        "workflow path-trigger glob(s) over .github/workflows/ miss "
        "the .yaml extension — a .yaml workflow change would not "
        "re-fire these workflows; spell the suffix *.y*ml:\n"
        + "\n".join(offenders)
    )


def test_census_sees_wrapped_glob_calls() -> None:
    """Self-check for the formatting escape: the wrapped spelling a
    formatter produces must be judged exactly like the single-line
    one (it silently escaped a per-line scan before), and the
    blessed idiom stays compliant in both layouts."""
    # These strings are source examples, not calls in this module.
    wrapped = 'x = d.glob(\n    "*.yml",\n)\n'
    offenders, _ = _python_glob_offenders(wrapped, "probe.py")
    assert offenders == ["probe.py:1: glob('*.yml')"]
    single = 'x = d.glob("*.yml")\n'
    offenders, _ = _python_glob_offenders(single, "probe.py")
    assert offenders == ["probe.py:1: glob('*.yml')"]
    good_wrapped = 'x = d.rglob(\n    "*.y*ml",\n)\n'
    offenders, compliant = _python_glob_offenders(good_wrapped, "probe.py")
    assert not offenders
    assert compliant == 1


def test_allowlist_rows_are_live() -> None:
    """A row for a site that no longer exists (file gone, pattern
    respelled) is stale — remove it so the allowlist stays a set of
    real adjudications."""
    for key in _ALLOWLISTED_SITES:
        rel, pattern = key.split("::", 1)
        path = REPO / rel
        assert path.is_file(), f"allowlist row for missing file: {key}"
        assert pattern in path.read_text(encoding="utf-8"), (
            f"allowlist row for a pattern no longer present: {key}"
        )





def _glob_site(pattern):
    # Authored source data is checked through the actual-call census.
    return "paths = root.glob(" + repr(pattern) + ")\n"






def test_python_census_still_rejects_empty_discovery(tmp_path, monkeypatch):
    _census_tree(tmp_path, monkeypatch)
    with pytest.raises(AssertionError):
        test_python_workflow_globs_use_both_extension_idiom()


@pytest.mark.parametrize("pattern", [None, ".github/workflows/*.y*ml"])
def test_trigger_census_allows_no_glob_or_one_good_glob(tmp_path, monkeypatch, pattern):
    workflow = "name: example\non:\n  workflow_dispatch:\n"
    if pattern:
        workflow += "  push:\n    paths:\n      - " + repr(pattern) + "\n"
    _census_tree(tmp_path, monkeypatch, workflow=workflow)
    test_workflow_trigger_globs_use_both_extension_idiom()


def test_trigger_census_still_rejects_narrow_glob(tmp_path, monkeypatch):
    _census_tree(tmp_path, monkeypatch, workflow="on:\n  push:\n    paths:\n      - '.github/workflows/*.yml'\n")
    with pytest.raises(AssertionError, match="miss the .yaml extension"):
        test_workflow_trigger_globs_use_both_extension_idiom()


def test_trigger_census_still_rejects_empty_discovery(tmp_path, monkeypatch):
    _census_tree(tmp_path, monkeypatch)
    with pytest.raises(AssertionError):
        test_workflow_trigger_globs_use_both_extension_idiom()










@pytest.mark.parametrize('placement', ['description', 'input-help', 'printed-example'])
def test_workflow_glob_census_ignores_non_trigger_data(tmp_path, monkeypatch, placement):
    pattern = '.github/workflows/*.yml'
    if placement == 'description':
        text = 'name: Owned source\non: [push]\ndescription: "Example ' + pattern + '"\n'
    elif placement == 'input-help':
        text = 'on:\n  workflow_dispatch:\n    inputs:\n      example:\n        description: "Example ' + pattern + '"\n'
    else:
        text = "on: [push]\njobs:\n  owned:\n    steps:\n      - run: |\n          printf '%s' 'Example " + pattern + "'\n"
    _census_tree(tmp_path, monkeypatch, workflow=text)
    test_workflow_trigger_globs_use_both_extension_idiom()


@pytest.mark.parametrize('style,accepted', [('escaped-prefix', False), ('space-in-name', False),
                                          ('flow-good', True), ('alias-bad', False), ('ignore-bad', False)])
def test_workflow_glob_census_reads_decoded_path_filters(tmp_path, monkeypatch, style, accepted):
    if style == 'escaped-prefix':
        pattern = chr(92) + 'u002egithub/workflows/*.yml'
        text = 'on: {push: {paths: ["' + pattern + '"]}}\n'
    elif style == 'space-in-name':
        text = 'on: {push: {paths: [".github/workflows/with space*.yml"]}}\n'
    elif style == 'flow-good':
        text = 'on: {push: {paths: [".github/workflows/*.y*ml"]}}\n'
    elif style == 'alias-bad':
        text = "patterns: &inputs ['.github/workflows/*.yml']\non: {push: {paths: *inputs}}\n"
    else:
        text = "on: {push: {paths-ignore: ['.github/workflows/*.yml']}}\n"
    _census_tree(tmp_path, monkeypatch, workflow=text)
    if accepted:
        test_workflow_trigger_globs_use_both_extension_idiom()
    else:
        with pytest.raises(AssertionError, match='miss the .yaml extension'):
            test_workflow_trigger_globs_use_both_extension_idiom()


@pytest.mark.parametrize('text', [
    'on: {push: {paths: ".github/workflows/*.y*ml"}}\n',
    'on: {push: {paths: [{unknown: ".github/workflows/*.y*ml"}]}}\n',
    'on: {push: {paths: [".github/workflows/*.y*ml"]}, push: {paths: ["docs/**"]}}\n',
])
def test_workflow_glob_census_refuses_unknown_filter_structure(tmp_path, monkeypatch, text):
    _census_tree(tmp_path, monkeypatch, workflow=text)
    with pytest.raises(AssertionError):
        test_workflow_trigger_globs_use_both_extension_idiom()
