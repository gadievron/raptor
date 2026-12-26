"""sca-pr-gate triggers must cover the SCA scanner's file-shape universe.

The gate's ``pull_request.paths`` list was hand-synced against
``packages/sca/file_shapes.py`` and had drifted: a PR editing only
``compose.yaml`` (a shape every full scan parses) never fired the
gate — no diff comment, no severity fail. This oracle derives the
requirement from the scanner surface itself: every public shape
predicate must have example paths, every example must satisfy its
predicate against the LIVE module (so a changed grammar invalidates
its examples), and every example must fire at least one trigger glob
— a new parser-supported shape cannot ship without its trigger.

Declared bounds, documented rather than silently missed:

* Glob matching here is the conservative GitHub translation (``*``
  within a segment, ``**`` across segments, and ``**/name`` requiring
  at least one leading segment) — examples therefore live in a
  subdirectory, sidestepping the root-level ``**/`` ambiguity in
  GitHub's matcher.
* ``is_compose_file`` matches case-insensitively; path globs are
  case-sensitive. An all-caps ``COMPOSE.YML`` reaches the scanner but
  not the gate — accepted, the ecosystem convention is lowercase.
* Exclusion/re-inclusion semantics are not implemented by this positive-glob
  matcher. Such filters are refused, including exclusions outside the examples;
  they must not be silently credited as complete trigger coverage.
* ``is_gitlab_ci_file`` matches by basename anywhere; the gate keys
  on the conventional root files (``.gitlab-ci.yml`` /
  ``.gitlab-ci.yaml``), so the gitlab examples are root-level.
"""

from __future__ import annotations

import sys
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]

_original_sys_path = sys.path
try:
    sys.path = [str(REPO / ".github/scripts"), *_original_sys_path]
    import ci_workflow_yaml as workflow_source

    _expected_reader = (REPO / ".github/scripts/ci_workflow_yaml.py").resolve()
    if (workflow_source.__file__ is None
            or Path(workflow_source.__file__).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml resolved outside the repository")
    if (workflow_source.__spec__ is None or workflow_source.__spec__.origin is None
            or Path(workflow_source.__spec__.origin).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml has a foreign import origin")
finally:
    sys.path = _original_sys_path

_WORKFLOW = REPO / ".github" / "workflows" / "sca-pr-gate.yml"
_SHAPES = REPO / "packages" / "sca" / "file_shapes.py"


def _load_file_shapes():
    # The package initializers use stdlib only; HTTP backends stay call-local.
    original_sys_path = sys.path
    try:
        sys.path = [str(REPO), *original_sys_path]
        from packages.sca import file_shapes

        if (file_shapes.__file__ is None
                or Path(file_shapes.__file__).resolve() != _SHAPES):
            raise ImportError("file_shapes resolved outside the repository")
        if (file_shapes.__spec__ is None or file_shapes.__spec__.origin is None
                or Path(file_shapes.__spec__.origin).resolve() != _SHAPES):
            raise ImportError("file_shapes has a foreign import origin")
        return file_shapes
    finally:
        sys.path = original_sys_path


def _trigger_paths() -> list[str]:
    try:
        workflow = workflow_source.load_mapping(_WORKFLOW.read_text(encoding="utf-8"))
    except workflow_source.SourceError as exc:
        raise AssertionError('unsupported workflow source') from exc
    events = workflow.get('on')
    assert isinstance(events, dict), 'workflow trigger mapping missing'
    event = events.get('pull_request')
    assert isinstance(event, dict), 'pull_request trigger mapping missing'
    patterns = event.get('paths')
    assert isinstance(patterns, list) and patterns, 'pull_request paths list missing or empty'
    assert all(isinstance(pattern, str) and pattern for pattern in patterns), 'literal path patterns required'
    # The existing matcher proves positive coverage only, not ordered
    # exclusions/re-inclusions. Check every pattern before any positive wins.
    exclusions = [pattern for pattern in patterns if pattern.startswith('!')]
    assert not exclusions, (
        'sca-pr-gate pull_request paths: ordered exclusion coverage is unsupported: '
        + ', '.join(exclusions)
    )
    return patterns


def _gh_match(pattern: str, path: str) -> bool:
    """Conservative GitHub Actions path-filter glob translation:
    ``*`` matches within a segment, ``**`` across segments."""
    rx = re.escape(pattern)
    rx = rx.replace(re.escape("**"), "\x00")
    rx = rx.replace(re.escape("*"), "[^/]*")
    rx = rx.replace("\x00", ".*")
    return re.fullmatch(rx, path) is not None


#: predicate name -> example paths that must (a) satisfy the predicate
#: and (b) fire the gate's path triggers.
EXAMPLES: dict[str, tuple[str, ...]] = {
    "is_dockerfile": (
        "svc/Dockerfile",
        "svc/Dockerfile.dev",
        "svc/Containerfile",
        "svc/api.Dockerfile",
        "svc/api.dockerfile",
    ),
    "is_compose_file": (
        "svc/compose.yml",
        "svc/compose.yaml",
        "svc/docker-compose.yml",
        "svc/docker-compose.dev.yaml",
        "svc/compose.override.yml",
        "svc/compose.override.yaml",
    ),
    "is_gha_workflow": (
        ".github/workflows/ci.yml",
        ".github/workflows/ci.yaml",
    ),
    "is_gha_workflow_or_action": (
        ".github/workflows/ci.yml",
        "actions/setup/action.yml",
        "actions/setup/action.yaml",
    ),
    "is_gitlab_ci_file": (
        ".gitlab-ci.yml",
        ".gitlab-ci.yaml",
    ),
}


def test_every_shape_predicate_has_examples() -> None:
    """Totality, both directions: a NEW public predicate in
    file_shapes fails here until it gets examples (and, via the
    coverage test, triggers); a removed one drops its stale row."""
    mod = _load_file_shapes()
    predicates = sorted(
        name for name in dir(mod)
        if name.startswith("is_") and callable(getattr(mod, name))
    )
    assert predicates == sorted(EXAMPLES), (
        "file_shapes predicates and the example table diverged — "
        "update EXAMPLES (and the sca-pr-gate triggers) for the "
        "changed shape universe"
    )


def test_examples_satisfy_their_predicates() -> None:
    """The derivation direction: examples are validated against the
    live scanner surface, so they cannot rot into asserting coverage
    of shapes the scanner no longer parses."""
    mod = _load_file_shapes()
    for name, examples in EXAMPLES.items():
        predicate = getattr(mod, name)
        for example in examples:
            assert predicate(Path(example)), (
                f"{name} no longer matches example {example!r} — "
                "the shape grammar changed; update the example and "
                "re-check the gate triggers"
            )


def test_triggers_cover_every_scanner_shape() -> None:
    triggers = _trigger_paths()
    assert triggers, "no triggers extracted"
    uncovered = sorted(
        f"{name}: {example}"
        for name, examples in EXAMPLES.items()
        for example in examples
        if not any(_gh_match(t, example) for t in triggers)
    )
    assert not uncovered, (
        "SCA scanner file shape(s) with no sca-pr-gate path trigger — "
        "a PR editing only such a file skips the gate:\n  "
        + "\n  ".join(uncovered)
    )


@pytest.mark.parametrize('layout', ['block', 'double-quoted', 'plain-flow', 'shared-alias', 'quoted-keys'])
def test_trigger_reader_uses_yaml_event_values(tmp_path, monkeypatch, layout):
    expected = ['core/**', '.github/**']
    if layout == 'block':
        text = "on:\n  pull_request:\n    paths:\n      - 'core/**'\n      - '.github/**'\n"
    elif layout == 'double-quoted':
        text = 'on:\n  pull_request:\n    paths:\n      - "core/**"\n      - ".github/**"\n'
    elif layout == 'plain-flow':
        text = 'on: {pull_request: {paths: [core/**, .github/**]}}\n'
    elif layout == 'shared-alias':
        text = "on:\n  push:\n    paths: &inputs ['core/**', '.github/**']\n  pull_request:\n    paths: *inputs\n"
    else:
        text = '"on": {"pull_request": {"paths": ["core/**", ".github/**"]}}\n'
    path = tmp_path / 'workflow.yml'
    path.write_text(text)
    monkeypatch.setitem(globals(), '_WORKFLOW', path)
    assert _trigger_paths() == expected


@pytest.mark.parametrize('fault', ['script-decoy', 'excluded-dockerfile', 'excluded-compose', 'empty', 'duplicate-event'])
def test_trigger_coverage_refuses_false_event_or_unknown_exclusions(tmp_path, monkeypatch, fault):
    if fault == 'script-decoy':
        text = ("on: {push: {paths: ['**']}}\njobs:\n  owned:\n    steps:\n"
                "      - run: |\n          pull_request:\n            paths:\n              - '**'\n")
    elif fault.startswith('excluded'):
        pattern = '!svc/Dockerfile' if fault == 'excluded-dockerfile' else '!**/compose.*'
        text = "on:\n  pull_request:\n    paths:\n      - '**'\n      - '" + pattern + "'\n"
    elif fault == 'empty':
        text = 'on: {pull_request: {paths: []}}\n'
    else:
        text = "on:\n  pull_request:\n    paths:\n      - '**'\n  pull_request:\n    paths:\n      - 'unrelated/**'\n"
    path = tmp_path / 'workflow.yml'
    path.write_text(text)
    monkeypatch.setitem(globals(), '_WORKFLOW', path)
    with pytest.raises(AssertionError):
        test_triggers_cover_every_scanner_shape()


def test_broad_literal_trigger_still_covers_independent_shape_examples(tmp_path, monkeypatch):
    path = tmp_path / 'workflow.yml'
    path.write_text("on:\n  pull_request:\n    paths:\n      - '**'\n")
    monkeypatch.setitem(globals(), '_WORKFLOW', path)
    test_triggers_cover_every_scanner_shape()
